"""RFC-compliant local HTTP/HTTPS CONNECT proxy mock with Basic Auth & Kill-Switch controls.

100% Python 3.12 stdlib, bound strictly to 127.0.0.1:0.
"""

from __future__ import annotations

import base64
import selectors
import socket
import socketserver
import threading
import time
import urllib.parse
from typing import Any, Literal

from mocks._net import (
    ActiveTunnel,
    ActiveTunnelRegistry,
    ManagedServerBase,
    ManagedTCPServer,
    force_close_socket,
    relay_bidirectional,
)

RejectMode = Literal["none", "502", "407", "close", "reset", "hang"]


def _read_http_head(sock: socket.socket, timeout: float = 5.0) -> tuple[bytes, bytes]:
    """Read HTTP request/response header block up to \\r\\n\\r\\n, returning (head, remainder)."""
    sock.settimeout(timeout)
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
        if len(buf) > 131072:
            break
    if b"\r\n\r\n" in buf:
        idx = buf.index(b"\r\n\r\n") + 4
        return buf[:idx], buf[idx:]
    return buf, b""


class MockHttpProxy(ManagedServerBase):
    """Local HTTP/CONNECT proxy supporting Basic Auth, domain_map, and Kill-Switch fault injection."""

    def __init__(
        self,
        *,
        username: str | None = None,
        password: str | None = None,
        domain_map: dict[str, str] | None = None,
    ) -> None:
        super().__init__()
        self.username = username
        self.password = password
        self.domain_map: dict[str, str] = dict(domain_map or {})
        self._lock = threading.Lock()
        self._tunnels = ActiveTunnelRegistry()
        self._reject_mode: RejectMode = "none"

        self.request_count: int = 0
        self.connect_targets: list[tuple[str, int]] = []
        self.http_requests: list[dict[str, Any]] = []
        self.auth_failures: int = 0
        self.saw_credentials: list[tuple[str, str]] = []

    @property
    def active_tunnel_count(self) -> int:
        return self._tunnels.active_count

    @property
    def proxy_url(self) -> str:
        if self.username is not None:
            u = urllib.parse.quote(self.username, safe="")
            p = urllib.parse.quote(self.password or "", safe="")
            return f"http://{u}:{p}@{self.host}:{self.port}"
        return f"http://{self.host}:{self.port}"

    def drop_active_tunnels(self, *, rst: bool = False) -> int:
        return self._tunnels.drop_all(rst=rst)

    def reject_new(self, mode: RejectMode = "502") -> None:
        with self._lock:
            self._reject_mode = mode

    def set_unreachable(self) -> None:
        """Drop all active tunnels and close listening socket -> ECONNREFUSED on new connects."""
        self.drop_active_tunnels(rst=True)
        self.stop()

    def _before_server_shutdown(self) -> None:
        self._tunnels.drop_all(rst=False)

    def _resolve_host(self, host: str) -> str:
        return self.domain_map.get(host, host)

    def _check_auth(self, headers: dict[str, str]) -> bool:
        if self.username is None:
            return True
        auth = headers.get("proxy-authorization", "")
        if not auth.lower().startswith("basic "):
            with self._lock:
                self.auth_failures += 1
            return False
        token = auth.split(" ", 1)[1].strip()
        try:
            decoded = base64.b64decode(token).decode("utf-8")
        except Exception:
            with self._lock:
                self.auth_failures += 1
            return False
        if ":" not in decoded:
            with self._lock:
                self.auth_failures += 1
            return False
        user, pwd = decoded.split(":", 1)
        with self._lock:
            self.saw_credentials.append((user, pwd))
        if user == self.username and pwd == (self.password or ""):
            return True
        with self._lock:
            self.auth_failures += 1
        return False

    def _send_407(self, sock: socket.socket) -> None:
        resp = (
            b"HTTP/1.1 407 Proxy Authentication Required\r\n"
            b'Proxy-Authenticate: Basic realm="CamoufoxE2E"\r\n'
            b"Content-Length: 0\r\n"
            b"Connection: close\r\n\r\n"
        )
        try:
            sock.sendall(resp)
        except OSError:
            pass

    def _send_502(self, sock: socket.socket) -> None:
        resp = (
            b"HTTP/1.1 502 Bad Gateway\r\n"
            b"Content-Length: 0\r\n"
            b"Connection: close\r\n\r\n"
        )
        try:
            sock.sendall(resp)
        except OSError:
            pass

    def _build_server(self) -> socketserver.BaseServer:
        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                sock: socket.socket = self.request
                with outer._lock:
                    mode = outer._reject_mode

                if mode == "close":
                    force_close_socket(sock, rst=False)
                    return
                if mode == "reset":
                    force_close_socket(sock, rst=True)
                    return
                if mode == "hang":
                    outer.shutdown_event.wait(30.0)
                    force_close_socket(sock, rst=False)
                    return

                try:
                    head_bytes, remainder = _read_http_head(sock, timeout=10.0)
                except OSError:
                    force_close_socket(sock)
                    return
                if not head_bytes:
                    force_close_socket(sock)
                    return

                text = head_bytes.decode("iso-8859-1", errors="replace")
                lines = text.split("\r\n")
                req_line = lines[0]
                parts = req_line.split(" ")
                if len(parts) < 3:
                    force_close_socket(sock)
                    return
                method, target, version = parts[0], parts[1], parts[2]

                headers_raw: list[tuple[str, str]] = []
                headers_lower: dict[str, str] = {}
                for ln in lines[1:]:
                    if not ln or ":" not in ln:
                        continue
                    k, v = ln.split(":", 1)
                    k_s, v_s = k.strip(), v.strip()
                    headers_raw.append((k_s, v_s))
                    headers_lower[k_s.lower()] = v_s

                if mode == "407":
                    with outer._lock:
                        outer.auth_failures += 1
                    outer._send_407(sock)
                    force_close_socket(sock)
                    return
                if mode == "502":
                    outer._send_502(sock)
                    force_close_socket(sock)
                    return

                if not outer._check_auth(headers_lower):
                    outer._send_407(sock)
                    force_close_socket(sock)
                    return

                with outer._lock:
                    outer.request_count += 1

                if method.upper() == "CONNECT":
                    self._handle_connect(sock, target, remainder)
                else:
                    self._handle_http_forward(sock, method, target, version, headers_raw, headers_lower, remainder)

            def _handle_connect(self, client_sock: socket.socket, target: str, remainder: bytes) -> None:
                if target.startswith("["):
                    # IPv6 [::1]:port
                    host_part, _, port_part = target[1:].partition("]:")
                    host, port = host_part, int(port_part or "443")
                elif ":" in target:
                    host, port_s = target.rsplit(":", 1)
                    port = int(port_s)
                else:
                    host, port = target, 443

                with outer._lock:
                    outer.connect_targets.append((host, port))

                resolved_host = outer._resolve_host(host)
                try:
                    upstream = socket.create_connection((resolved_host, port), timeout=5.0)
                except OSError:
                    outer._send_502(client_sock)
                    force_close_socket(client_sock)
                    return

                try:
                    client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                except OSError:
                    force_close_socket(upstream)
                    force_close_socket(client_sock)
                    return

                relay_bidirectional(
                    client_sock,
                    upstream,
                    server_shutdown_event=outer.shutdown_event,
                    registry=outer._tunnels,
                    initial_upstream_bytes=remainder,
                )

            def _handle_http_forward(
                self,
                client_sock: socket.socket,
                method: str,
                target: str,
                version: str,
                headers_raw: list[tuple[str, str]],
                headers_lower: dict[str, str],
                remainder: bytes,
            ) -> None:
                parsed = urllib.parse.urlsplit(target)
                host = parsed.hostname
                port = parsed.port or (443 if parsed.scheme == "https" else 80)
                if not host:
                    # Origin-form fallback via Host header
                    host_hdr = headers_lower.get("host", "")
                    if ":" in host_hdr:
                        host, p_s = host_hdr.rsplit(":", 1)
                        port = int(p_s)
                    else:
                        host = host_hdr
                        port = 80
                origin_path = parsed.path or "/"
                if parsed.query:
                    origin_path = f"{origin_path}?{parsed.query}"

                content_len = int(headers_lower.get("content-length", "0") or "0")
                body = remainder
                while len(body) < content_len:
                    chunk = client_sock.recv(min(16384, content_len - len(body)))
                    if not chunk:
                        break
                    body += chunk

                with outer._lock:
                    outer.http_requests.append(
                        {
                            "method": method,
                            "target": target,
                            "host": host,
                            "port": port,
                            "path": origin_path,
                            "headers": dict(headers_raw),
                        }
                    )

                resolved_host = outer._resolve_host(host)
                try:
                    upstream = socket.create_connection((resolved_host, port), timeout=5.0)
                except OSError:
                    outer._send_502(client_sock)
                    force_close_socket(client_sock)
                    return

                fwd_headers: list[str] = [f"{method} {origin_path} HTTP/1.1"]
                has_host = False
                for k, v in headers_raw:
                    kl = k.lower()
                    if kl in ("proxy-authorization", "proxy-connection", "connection"):
                        continue
                    if kl == "host":
                        has_host = True
                    fwd_headers.append(f"{k}: {v}")
                if not has_host:
                    host_val = f"{host}:{port}" if port not in (80, 443) else host
                    fwd_headers.append(f"Host: {host_val}")
                fwd_headers.append("Connection: close")
                raw_req = ("\r\n".join(fwd_headers) + "\r\n\r\n").encode("iso-8859-1") + body

                tunnel = ActiveTunnel(client_sock=client_sock, upstream_sock=upstream)
                tid = outer._tunnels.register(tunnel)
                sel = selectors.DefaultSelector()
                try:
                    if tunnel.stop_event.is_set() or outer.shutdown_event.is_set():
                        return
                    upstream.settimeout(5.0)
                    upstream.sendall(raw_req)
                    upstream.setblocking(False)
                    sel.register(upstream, selectors.EVENT_READ)
                    client_sock.settimeout(5.0)
                    last_activity = time.monotonic()
                    while not tunnel.stop_event.is_set() and not outer.shutdown_event.is_set():
                        if time.monotonic() - last_activity >= 10.0:
                            break
                        try:
                            events = sel.select(timeout=0.05)
                        except (OSError, ValueError):
                            break
                        if not events:
                            continue
                        try:
                            resp_chunk = upstream.recv(16384)
                        except BlockingIOError:
                            continue
                        if not resp_chunk:
                            break
                        last_activity = time.monotonic()
                        client_sock.sendall(resp_chunk)
                except (OSError, ValueError):
                    pass
                finally:
                    try:
                        sel.close()
                    except Exception:
                        pass
                    # Unregister BEFORE closing client_sock so caller observing EOF sees active_tunnel_count == 0.
                    outer._tunnels.unregister(tid)
                    force_close_socket(upstream)
                    force_close_socket(client_sock)

        return ManagedTCPServer(("127.0.0.1", 0), Handler)

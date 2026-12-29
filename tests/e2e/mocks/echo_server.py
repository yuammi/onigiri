"""Local HTTP & raw TCP Echo Servers bound strictly to 127.0.0.1:0.

Used to prove proxy forwarding, Kill-Switch zero-direct-fallback invariants,
and local Playwright Chromium page rendering without external internet access.
"""

from __future__ import annotations

import http.server
import json
import socket
import socketserver
import threading
import time
from dataclasses import dataclass
from typing import Any

from mocks._net import ManagedServerBase, ManagedTCPServer, force_close_socket


@dataclass(frozen=True)
class EchoRequest:
    seq: int
    method: str
    path: str
    headers: dict[str, str]
    body: bytes
    client_ip: str
    client_port: int
    timestamp: float


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    block_on_close = False

    def handle_error(self, request: Any, client_address: Any) -> None:
        return


class HttpEchoServer(ManagedServerBase):
    """Loopback HTTP echo server with request recording, status/delay routes, and HTML test page."""

    def __init__(self, *, default_html: str | None = None) -> None:
        super().__init__()
        self._req_lock = threading.Lock()
        self._req_cond = threading.Condition(self._req_lock)
        self._requests: list[EchoRequest] = []
        self._seq = 0
        self.default_html = default_html or (
            "<!doctype html><html><head><title>Camoufox E2E Echo</title></head>"
            "<body><h1 id='heading'>Camoufox E2E Ready</h1></body></html>"
        )

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def requests(self) -> list[EchoRequest]:
        with self._req_lock:
            return list(self._requests)

    def reset_requests(self) -> None:
        with self._req_lock:
            self._requests.clear()

    def wait_for_requests(self, count: int, timeout: float = 5.0) -> list[EchoRequest]:
        deadline = time.monotonic() + timeout
        with self._req_cond:
            while len(self._requests) < count:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._req_cond.wait(timeout=remaining)
            return list(self._requests)

    def _record(
        self, method: str, path: str, headers: dict[str, str], body: bytes, client_address: tuple[str, int]
    ) -> EchoRequest:
        with self._req_cond:
            self._seq += 1
            rec = EchoRequest(
                seq=self._seq,
                method=method,
                path=path,
                headers=headers,
                body=body,
                client_ip=client_address[0],
                client_port=client_address[1],
                timestamp=time.time(),
            )
            self._requests.append(rec)
            self._req_cond.notify_all()
            return rec

    def _build_server(self) -> socketserver.BaseServer:
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _handle_any(self, method: str) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(length) if length > 0 else b""
                hdrs = {k: v for k, v in self.headers.items()}
                rec = outer._record(method, self.path, hdrs, body, self.client_address)

                if self.path.startswith("/delay/"):
                    try:
                        ms = int(self.path.split("/delay/", 1)[1].split("?")[0])
                    except ValueError:
                        ms = 100
                    outer.shutdown_event.wait(max(0.0, ms / 1000.0))

                if self.path.startswith("/status/"):
                    try:
                        code = int(self.path.split("/status/", 1)[1].split("?")[0])
                    except ValueError:
                        code = 200
                    payload = json.dumps({"status": code, "path": self.path, "seq": rec.seq}).encode("utf-8")
                    self._send_bytes(code, "application/json", payload)
                    return

                if self.path == "/ip" or self.path.startswith("/ip?"):
                    payload = json.dumps({"ip": rec.client_ip}).encode("utf-8")
                    self._send_bytes(200, "application/json", payload)
                    return

                if self.path == "/html" or self.path.startswith("/html?"):
                    payload = outer.default_html.encode("utf-8")
                    self._send_bytes(200, "text/html; charset=utf-8", payload)
                    return

                payload = json.dumps(
                    {
                        "method": method,
                        "path": self.path,
                        "headers": hdrs,
                        "body": body.decode("utf-8", errors="replace"),
                        "client_ip": rec.client_ip,
                        "client_port": rec.client_port,
                        "server_port": outer.port,
                        "request_seq": rec.seq,
                    }
                ).encode("utf-8")
                self._send_bytes(200, "application/json", payload)

            def _send_bytes(self, status: int, content_type: str, data: bytes) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "HEAD":
                    try:
                        self.wfile.write(data)
                    except OSError:
                        pass

            def do_GET(self) -> None:
                self._handle_any("GET")

            def do_POST(self) -> None:
                self._handle_any("POST")

            def do_PUT(self) -> None:
                self._handle_any("PUT")

            def do_DELETE(self) -> None:
                self._handle_any("DELETE")

            def do_HEAD(self) -> None:
                self._handle_any("HEAD")

        return _ThreadingHTTPServer(("127.0.0.1", 0), Handler)


class TcpEchoServer(ManagedServerBase):
    """Loopback raw TCP echo server for persistent CONNECT/SOCKS5 tunnel & Kill-Switch tests."""

    def __init__(self) -> None:
        super().__init__()
        self._lock = threading.Lock()
        self.connections_accepted: int = 0
        self.bytes_received: int = 0
        self.received_chunks: list[bytes] = []
        self._active_sockets: set[socket.socket] = set()

    @property
    def active_connections(self) -> int:
        with self._lock:
            return len(self._active_sockets)

    def reset_stats(self) -> None:
        with self._lock:
            self.connections_accepted = 0
            self.bytes_received = 0
            self.received_chunks.clear()

    def _before_server_shutdown(self) -> None:
        with self._lock:
            socks = list(self._active_sockets)
        for s in socks:
            force_close_socket(s, rst=False)

    def _build_server(self) -> socketserver.BaseServer:
        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                sock: socket.socket = self.request
                sock.settimeout(0.2)
                with outer._lock:
                    outer.connections_accepted += 1
                    outer._active_sockets.add(sock)
                try:
                    buf = b""
                    while not outer.shutdown_event.is_set():
                        try:
                            data = sock.recv(4096)
                        except socket.timeout:
                            continue
                        except OSError:
                            break
                        if not data:
                            break
                        with outer._lock:
                            outer.bytes_received += len(data)
                            outer.received_chunks.append(data)
                        buf += data
                        while b"\n" in buf:
                            line, buf = buf.split(b"\n", 1)
                            if line == b"WHOAMI":
                                reply = f"PEER={self.client_address[0]}:{self.client_address[1]}\n".encode("utf-8")
                            elif line.startswith(b"PING "):
                                reply = b"PONG " + line[5:] + b"\n"
                            else:
                                reply = line + b"\n"
                            sock.sendall(reply)
                        if buf and not buf.startswith((b"PING", b"WHOAMI")):
                            sock.sendall(buf)
                            buf = b""
                except OSError:
                    pass
                finally:
                    with outer._lock:
                        outer._active_sockets.discard(sock)
                    force_close_socket(sock)

        return ManagedTCPServer(("127.0.0.1", 0), Handler)

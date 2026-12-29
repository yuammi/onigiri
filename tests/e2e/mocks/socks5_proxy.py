"""RFC 1928 + RFC 1929 local SOCKS5 proxy mock with ATYP=0x03 remote DNS observability
and Kill-Switch controls.

100% Python 3.12 stdlib, bound strictly to 127.0.0.1:0.
"""

from __future__ import annotations

import socket
import socketserver
import struct
import threading
import urllib.parse
from dataclasses import dataclass
from typing import Literal

from mocks._net import (
    ActiveTunnelRegistry,
    ManagedServerBase,
    ManagedTCPServer,
    force_close_socket,
    relay_bidirectional,
)

SocksRejectMode = Literal["none", "close", "reset", "refused", "general_fail", "auth_fail", "hang"]


@dataclass(frozen=True)
class SocksTarget:
    atyp: Literal["ipv4", "domain", "ipv6"]
    host: str
    port: int


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("Unexpected EOF reading SOCKS5 frame")
        buf.extend(chunk)
    return bytes(buf)


class MockSocks5Proxy(ManagedServerBase):
    """RFC 1928/1929 SOCKS5 proxy supporting IPv4/DOMAINNAME/IPv6, remote DNS proof, and Kill-Switch."""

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
        self._reject_mode: SocksRejectMode = "none"
        self._force_auth_failure: bool = False

        self.request_count: int = 0
        self.connect_targets: list[SocksTarget] = []
        self.auth_failures: int = 0
        self.saw_credentials: list[tuple[str, str]] = []

    @property
    def active_tunnel_count(self) -> int:
        return self._tunnels.active_count

    @property
    def domain_targets(self) -> list[tuple[str, int]]:
        with self._lock:
            return [(t.host, t.port) for t in self.connect_targets if t.atyp == "domain"]

    @property
    def saw_domain_atyp(self) -> bool:
        with self._lock:
            return any(t.atyp == "domain" for t in self.connect_targets)

    @property
    def proxy_url(self) -> str:
        if self.username is not None:
            u = urllib.parse.quote(self.username, safe="")
            p = urllib.parse.quote(self.password or "", safe="")
            return f"socks5://{u}:{p}@{self.host}:{self.port}"
        return f"socks5://{self.host}:{self.port}"

    def drop_active_tunnels(self, *, rst: bool = False) -> int:
        return self._tunnels.drop_all(rst=rst)

    def set_auth_failure(self, enabled: bool = True) -> None:
        with self._lock:
            self._force_auth_failure = enabled

    def reject_new(self, mode: SocksRejectMode = "general_fail") -> None:
        with self._lock:
            self._reject_mode = mode

    def set_unreachable(self) -> None:
        self.drop_active_tunnels(rst=True)
        self.stop()

    def _before_server_shutdown(self) -> None:
        self._tunnels.drop_all(rst=False)

    def _resolve_host(self, host: str) -> str:
        return self.domain_map.get(host, host)

    @staticmethod
    def _send_reply(sock: socket.socket, rep: int, bind_ip: str = "127.0.0.1", bind_port: int = 0) -> None:
        try:
            packed_ip = socket.inet_aton(bind_ip)
        except OSError:
            packed_ip = b"\x00\x00\x00\x00"
        frame = struct.pack("!BBBB4sH", 0x05, rep, 0x00, 0x01, packed_ip, bind_port)
        try:
            sock.sendall(frame)
        except OSError:
            pass

    def _build_server(self) -> socketserver.BaseServer:
        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                sock: socket.socket = self.request
                sock.settimeout(10.0)

                with outer._lock:
                    mode = outer._reject_mode
                    force_auth_fail = outer._force_auth_failure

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
                    # 1. RFC 1928 Greeting: VER(1) NMETHODS(1) METHODS(NMETHODS)
                    ver, nmethods = _recv_exact(sock, 2)
                    if ver != 0x05 or nmethods == 0:
                        force_close_socket(sock)
                        return
                    methods = _recv_exact(sock, nmethods)

                    need_auth = outer.username is not None
                    if need_auth:
                        if 0x02 not in methods:
                            with outer._lock:
                                outer.auth_failures += 1
                            sock.sendall(b"\x05\xff")
                            force_close_socket(sock)
                            return
                        sock.sendall(b"\x05\x02")
                        # 2. RFC 1929 Username/Password Subnegotiation
                        sub_ver = _recv_exact(sock, 1)[0]
                        if sub_ver != 0x01:
                            with outer._lock:
                                outer.auth_failures += 1
                            sock.sendall(b"\x01\x01")
                            force_close_socket(sock)
                            return
                        ulen = _recv_exact(sock, 1)[0]
                        uname = _recv_exact(sock, ulen).decode("utf-8", errors="replace")
                        plen = _recv_exact(sock, 1)[0]
                        passwd = _recv_exact(sock, plen).decode("utf-8", errors="replace")
                        with outer._lock:
                            outer.saw_credentials.append((uname, passwd))

                        if (
                            force_auth_fail
                            or mode == "auth_fail"
                            or uname != outer.username
                            or passwd != (outer.password or "")
                        ):
                            with outer._lock:
                                outer.auth_failures += 1
                            sock.sendall(b"\x01\x01")
                            force_close_socket(sock)
                            return
                        sock.sendall(b"\x01\x00")
                    else:
                        if force_auth_fail or mode == "auth_fail":
                            with outer._lock:
                                outer.auth_failures += 1
                            sock.sendall(b"\x05\xff")
                            force_close_socket(sock)
                            return
                        if 0x00 not in methods:
                            sock.sendall(b"\x05\xff")
                            force_close_socket(sock)
                            return
                        sock.sendall(b"\x05\x00")

                    # 3. RFC 1928 Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT(2)
                    r_ver, cmd, _rsv, atyp = _recv_exact(sock, 4)
                    if r_ver != 0x05 or cmd != 0x01:
                        outer._send_reply(sock, 0x07)  # Command not supported
                        force_close_socket(sock)
                        return

                    if atyp == 0x01:
                        raw_ip = _recv_exact(sock, 4)
                        host = socket.inet_ntop(socket.AF_INET, raw_ip)
                        atyp_label: Literal["ipv4", "domain", "ipv6"] = "ipv4"
                    elif atyp == 0x03:
                        dlen = _recv_exact(sock, 1)[0]
                        host = _recv_exact(sock, dlen).decode("utf-8", errors="replace")
                        atyp_label = "domain"
                    elif atyp == 0x04:
                        raw_ip6 = _recv_exact(sock, 16)
                        host = socket.inet_ntop(socket.AF_INET6, raw_ip6)
                        atyp_label = "ipv6"
                    else:
                        outer._send_reply(sock, 0x08)  # Address type not supported
                        force_close_socket(sock)
                        return

                    port = struct.unpack("!H", _recv_exact(sock, 2))[0]
                    target = SocksTarget(atyp=atyp_label, host=host, port=port)
                    with outer._lock:
                        outer.request_count += 1
                        outer.connect_targets.append(target)

                    if mode == "refused":
                        outer._send_reply(sock, 0x05)
                        force_close_socket(sock)
                        return
                    if mode == "general_fail":
                        outer._send_reply(sock, 0x01)
                        force_close_socket(sock)
                        return

                    resolved_host = outer._resolve_host(host)
                    try:
                        upstream = socket.create_connection((resolved_host, port), timeout=5.0)
                    except OSError:
                        outer._send_reply(sock, 0x05)
                        force_close_socket(sock)
                        return

                    bind_addr = upstream.getsockname()
                    outer._send_reply(sock, 0x00, "127.0.0.1", int(bind_addr[1]))

                    relay_bidirectional(
                        sock,
                        upstream,
                        server_shutdown_event=outer.shutdown_event,
                        registry=outer._tunnels,
                    )
                except (EOFError, OSError):
                    force_close_socket(sock)

        return ManagedTCPServer(("127.0.0.1", 0), Handler)

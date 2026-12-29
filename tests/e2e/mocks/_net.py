"""Shared networking primitives for deterministic, leak-free local mock servers.

100% Python 3.12 stdlib. All sockets bind strictly to 127.0.0.1:0.
"""

from __future__ import annotations

import selectors
import socket
import socketserver
import struct
import threading
from dataclasses import dataclass, field
from typing import Any


def unused_local_port() -> int:
    """Allocate an ephemeral free TCP port on 127.0.0.1."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def force_close_socket(sock: socket.socket | None, *, rst: bool = False) -> None:
    """Safely shut down and close a socket, optionally forcing immediate TCP RST."""
    if sock is None:
        return
    try:
        if rst:
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            except OSError:
                pass
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    finally:
        try:
            sock.close()
        except OSError:
            pass


@dataclass
class ActiveTunnel:
    client_sock: socket.socket
    upstream_sock: socket.socket
    stop_event: threading.Event = field(default_factory=threading.Event)


class ActiveTunnelRegistry:
    """Thread-safe tracker for open proxy tunnels supporting instant Kill-Switch drop."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._tunnels: set[int] = set()
        self._by_id: dict[int, ActiveTunnel] = {}

    def register(self, tunnel: ActiveTunnel) -> int:
        tid = id(tunnel)
        with self._lock:
            self._tunnels.add(tid)
            self._by_id[tid] = tunnel
        return tid

    def unregister(self, tid: int) -> None:
        with self._lock:
            self._tunnels.discard(tid)
            self._by_id.pop(tid, None)

    @property
    def active_count(self) -> int:
        with self._lock:
            return len(self._by_id)

    def drop_all(self, *, rst: bool = False) -> int:
        with self._lock:
            snapshot = list(self._by_id.values())
        for tunnel in snapshot:
            tunnel.stop_event.set()
            force_close_socket(tunnel.client_sock, rst=rst)
            force_close_socket(tunnel.upstream_sock, rst=rst)
        return len(snapshot)


def relay_bidirectional(
    client_sock: socket.socket,
    upstream_sock: socket.socket,
    *,
    server_shutdown_event: threading.Event,
    registry: ActiveTunnelRegistry | None = None,
    initial_upstream_bytes: bytes = b"",
    bufsize: int = 16384,
) -> None:
    """Bidirectional TCP relay with clean Kill-Switch termination & zero FD leaks."""
    tunnel = ActiveTunnel(client_sock=client_sock, upstream_sock=upstream_sock)
    tid = registry.register(tunnel) if registry is not None else None
    sel = selectors.DefaultSelector()
    try:
        if initial_upstream_bytes:
            upstream_sock.sendall(initial_upstream_bytes)

        client_sock.setblocking(False)
        upstream_sock.setblocking(False)
        sel.register(client_sock, selectors.EVENT_READ, upstream_sock)
        sel.register(upstream_sock, selectors.EVENT_READ, client_sock)

        while not tunnel.stop_event.is_set() and not server_shutdown_event.is_set():
            try:
                events = sel.select(timeout=0.05)
            except (OSError, ValueError):
                break
            if not events:
                continue
            done = False
            for key, _ in events:
                src: socket.socket = key.fileobj  # type: ignore[assignment]
                dst: socket.socket = key.data
                try:
                    chunk = src.recv(bufsize)
                except BlockingIOError:
                    continue
                except (ConnectionResetError, BrokenPipeError, OSError):
                    done = True
                    break
                if not chunk:
                    done = True
                    break
                try:
                    # Switch temporarily to blocking send with timeout so partial sends don't drop.
                    dst.setblocking(True)
                    dst.settimeout(5.0)
                    dst.sendall(chunk)
                    dst.setblocking(False)
                except (ConnectionResetError, BrokenPipeError, TimeoutError, OSError):
                    done = True
                    break
            if done:
                break
    except (ConnectionResetError, BrokenPipeError, TimeoutError, OSError):
        pass
    finally:
        try:
            sel.close()
        except Exception:
            pass
        if registry is not None and tid is not None:
            registry.unregister(tid)
        force_close_socket(upstream_sock)
        force_close_socket(client_sock)


class ManagedTCPServer(socketserver.ThreadingTCPServer):
    """ThreadingTCPServer bound cleanly on 127.0.0.1:0 with non-blocking teardown."""

    allow_reuse_address = True
    daemon_threads = True
    block_on_close = False

    def handle_error(self, request: Any, client_address: Any) -> None:
        # Suppress noisy tracebacks on intentional Kill-Switch resets / client disconnects.
        return


class ManagedServerBase:
    """Lifecycle base class with context-manager start/stop and deterministic readiness."""

    def __init__(self) -> None:
        self.shutdown_event = threading.Event()
        self._ready_event = threading.Event()
        self._server: socketserver.BaseServer | None = None
        self._thread: threading.Thread | None = None
        self._stopped = False
        self._state_lock = threading.Lock()
        self.host: str = "127.0.0.1"
        self.port: int = 0

    def _build_server(self) -> socketserver.BaseServer:
        raise NotImplementedError

    def _before_server_shutdown(self) -> None:
        """Hook called prior to server.shutdown() to cut active connections/tunnels."""

    def start(self) -> "ManagedServerBase":
        self.shutdown_event.clear()
        self._stopped = False
        self._server = self._build_server()
        addr = self._server.server_address
        self.host = str(addr[0])
        self.port = int(addr[1])

        def _serve() -> None:
            self._ready_event.set()
            assert self._server is not None
            try:
                self._server.serve_forever(poll_interval=0.05)
            except OSError:
                pass

        self._thread = threading.Thread(
            target=_serve,
            name=f"{self.__class__.__name__}-{self.port}",
            daemon=True,
        )
        self._thread.start()
        if not self._ready_event.wait(timeout=5.0):
            raise RuntimeError(f"{self.__class__.__name__} failed to start within 5s")
        return self

    def stop(self) -> None:
        with self._state_lock:
            if self._stopped:
                return
            self._stopped = True
        self.shutdown_event.set()
        self._before_server_shutdown()
        srv = self._server
        if srv is not None:
            try:
                srv.shutdown()
            except Exception:
                pass
            try:
                srv.server_close()
            except Exception:
                pass
        thr = self._thread
        if thr is not None and thr.is_alive():
            thr.join(timeout=3.0)

    def __enter__(self) -> Any:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

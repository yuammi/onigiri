"""Shared opaque-box scenario helpers used across Tiers 1–4.

Keeps individual test functions concise, readable, and strictly black-box.
100% Python 3.12 stdlib.
"""

from __future__ import annotations

import json
import os
import re
import socket
import struct
import time
from pathlib import Path
from typing import Any

from harness.cli_client import CfmCliSession
from mocks.fake_camoufox import build_fake_kernel_zip


def wait_until(predicate: Any, *, timeout: float = 10.0, interval: float = 0.05, msg: str = "condition") -> Any:
    """Poll `predicate()` until truthy or raise TimeoutError."""
    deadline = time.monotonic() + timeout
    last_val = None
    while time.monotonic() < deadline:
        last_val = predicate()
        if last_val:
            return last_val
        time.sleep(interval)
    raise TimeoutError(f"Timed out after {timeout}s waiting for {msg} (last={last_val!r})")


def pid_is_alive(pid: int) -> bool:
    """Return True if a POSIX process exists and is not a zombie."""
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    stat_file = Path(f"/proc/{pid}/stat")
    if stat_file.is_file():
        try:
            txt = stat_file.read_text(encoding="utf-8", errors="ignore")
            rparen = txt.rfind(")")
            if rparen != -1:
                state = txt[rparen + 2 : rparen + 3]
                if state == "Z":
                    return False
        except OSError:
            pass
    return True


def seed_active_kernel(
    session: CfmCliSession,
    tmp_path: Path,
    *,
    version: str = "159.0-beta.43",
    padding_bytes: int = 8192,
    properties_override: list[dict[str, Any]] | None = None,
    include_ubo: bool = True,
    set_active: bool = True,
) -> tuple[dict[str, Any], Path]:
    """Build a fake Camoufox `.zip`, import it via `import_offline_kernel`, and optionally activate it."""
    zip_path = tmp_path / f"camoufox-{version}-lin.x86_64.zip"
    build_fake_kernel_zip(
        zip_path,
        version=version,
        platform="lin.x86_64",
        padding_bytes=padding_bytes,
        properties_override=properties_override,
        include_ubo=include_ubo,
    )
    record = session.call("import_offline_kernel", {"zip_path": str(zip_path)})
    if set_active:
        session.call("set_active_kernel", {"version": record.get("version", version)})
    return record, zip_path


def seed_proxy(
    session: CfmCliSession,
    *,
    name: str,
    protocol: str,
    host: str,
    port: int,
    username: str | None = None,
    password: str | None = None,
    check: bool = False,
) -> dict[str, Any]:
    req: dict[str, Any] = {
        "name": name,
        "protocol": protocol,
        "host": host,
        "port": port,
    }
    if username is not None:
        req["username"] = username
    if password is not None:
        req["password"] = password
    proxy = session.call("upsert_proxy", req)
    if check:
        session.call("check_proxy", {"id": proxy["id"]})
        proxies = session.call("list_proxies", {})
        for p in proxies:
            if p["id"] == proxy["id"]:
                proxy = p
                break
    return proxy


def browser_data_dir(data_root: Path, profile_id: str) -> Path:
    return data_root / "profiles" / profile_id / "browser_data"


def write_fake_control(data_root: Path, profile_id: str, control: dict[str, Any]) -> Path:
    bdir = browser_data_dir(data_root, profile_id)
    bdir.mkdir(parents=True, exist_ok=True)
    ctrl_path = bdir / "cfm_fake_control.json"
    ctrl_path.write_text(json.dumps(control, indent=2), encoding="utf-8")
    return ctrl_path


def wait_for_capture(data_root: Path, profile_id: str, *, timeout: float = 10.0) -> dict[str, Any]:
    """Wait for fake `camoufox-bin` to atomically write `<browser_data>/cfm_capture.json`."""
    cap_path = browser_data_dir(data_root, profile_id) / "cfm_capture.json"

    def _read() -> dict[str, Any] | None:
        if cap_path.is_file():
            try:
                return json.loads(cap_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                return None
        return None

    return wait_until(_read, timeout=timeout, msg=f"cfm_capture.json for {profile_id}")


def launch_and_capture(
    session: CfmCliSession,
    data_root: Path,
    profile_id: str,
    *,
    force_ignore_warnings: bool = False,
    control: dict[str, Any] | None = None,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Clear old capture, optionally write control file, call `launch_profile`, and read capture JSON."""
    bdir = browser_data_dir(data_root, profile_id)
    cap_path = bdir / "cfm_capture.json"
    if cap_path.exists():
        cap_path.unlink()
    if control is not None:
        write_fake_control(data_root, profile_id, control)
    session.call(
        "launch_profile",
        {"id": profile_id, "opts": {"force_ignore_warnings": force_ignore_warnings}},
        timeout=timeout,
    )
    return wait_for_capture(data_root, profile_id, timeout=timeout)


def parse_user_js_prefs(user_js_text: str) -> dict[str, Any]:
    """Parse `user_pref("key", value);` lines from Firefox `user.js`."""
    prefs: dict[str, Any] = {}
    for m in re.finditer(r'user_pref\(\s*"([^"]+)"\s*,\s*(.+?)\s*\)\s*;', user_js_text):
        key, raw_val = m.group(1), m.group(2).strip()
        if raw_val == "true":
            prefs[key] = True
        elif raw_val == "false":
            prefs[key] = False
        elif raw_val.startswith('"') and raw_val.endswith('"'):
            prefs[key] = json.loads(raw_val)
        else:
            try:
                prefs[key] = int(raw_val)
            except ValueError:
                prefs[key] = raw_val
    return prefs


def probe_http_through_proxy(proxy_host: str, proxy_port: int, target_url: str, *, timeout: float = 5.0) -> tuple[int, bytes]:
    """Send a plain HTTP proxy request (NO Proxy-Authorization) directly over TCP socket."""
    with socket.create_connection((proxy_host, proxy_port), timeout=timeout) as s:
        s.settimeout(timeout)
        req = f"GET {target_url} HTTP/1.1\r\nHost: target.local\r\nConnection: close\r\n\r\n".encode("ascii")
        s.sendall(req)
        chunks: list[bytes] = []
        while True:
            data = s.recv(8192)
            if not data:
                break
            chunks.append(data)
    raw = b"".join(chunks)
    if not raw:
        raise EOFError("Empty response from proxy")
    head, _, body = raw.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
    parts = status_line.split(" ")
    status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    return status, body


def probe_connect_through_proxy(
    proxy_host: str,
    proxy_port: int,
    target_host: str,
    target_port: int,
    payload: bytes = b"PING bridge\n",
    *,
    timeout: float = 5.0,
) -> tuple[int, bytes]:
    """Open an HTTP CONNECT tunnel (NO Proxy-Authorization) and exchange one echo round-trip."""
    with socket.create_connection((proxy_host, proxy_port), timeout=timeout) as s:
        s.settimeout(timeout)
        req = f"CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n\r\n".encode(
            "ascii"
        )
        s.sendall(req)
        head = b""
        while b"\r\n\r\n" not in head:
            c = s.recv(1024)
            if not c:
                break
            head += c
        status_line = head.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
        parts = status_line.split(" ")
        status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        if status != 200:
            return status, head
        s.sendall(payload)
        reply = s.recv(4096)
        return status, reply


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _read_socks5_reply(sock: socket.socket) -> bytes:
    head = _recv_exact(sock, 4)
    if len(head) < 4:
        return head
    atyp = head[3]
    if atyp == 0x01:
        return head + _recv_exact(sock, 6)  # 4B IPv4 + 2B port
    if atyp == 0x03:
        len_b = _recv_exact(sock, 1)
        if not len_b:
            return head
        return head + len_b + _recv_exact(sock, len_b[0] + 2)  # NB domain + 2B port
    if atyp == 0x04:
        return head + _recv_exact(sock, 18)  # 16B IPv6 + 2B port
    return head


def probe_socks5_through_proxy(
    proxy_host: str,
    proxy_port: int,
    target_host: str,
    target_port: int,
    payload: bytes = b"PING socks5\n",
    *,
    timeout: float = 5.0,
) -> tuple[int, bytes]:
    """Open a no-auth SOCKS5 ATYP=0x03 (DOMAINNAME) tunnel to loopback bridge and echo one round-trip."""
    with socket.create_connection((proxy_host, proxy_port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")
        greeting = _recv_exact(s, 2)
        if greeting != b"\x05\x00":
            raise OSError(f"Unexpected SOCKS5 greeting reply: {greeting!r}")
        hb = target_host.encode("utf-8")
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack("!H", target_port))
        rep = _read_socks5_reply(s)
        if len(rep) < 2:
            raise EOFError("Truncated SOCKS5 connect reply")
        if rep[0] != 0x05:
            raise OSError(f"Invalid SOCKS5 reply version: {rep!r}")
        rep_code = rep[1]
        if rep_code != 0x00:
            return rep_code, rep
        if len(rep) < 4:
            raise EOFError(f"Truncated SOCKS5 success header: {rep!r}")
        atyp = rep[3]
        expected_len = 10 if atyp == 0x01 else (22 if atyp == 0x04 else (7 + rep[4] if atyp == 0x03 and len(rep) >= 5 else -1))
        if len(rep) != expected_len:
            raise EOFError(f"Truncated or invalid-ATYP SOCKS5 reply: {rep!r}")
        s.sendall(payload)
        reply = s.recv(4096)
        return 0, reply


def assert_socket_cut_promptly(
    sock: socket.socket,
    *,
    timeout: float = 3.0,
    context: str = "active bridge tunnel",
) -> None:
    """Assert an active tunnel socket closes (EOF) or resets (RST/EPIPE) promptly; NEVER swallow TimeoutError."""
    sock.settimeout(timeout)
    try:
        data = sock.recv(1024)
    except TimeoutError as exc:
        raise AssertionError(
            f"Kill-Switch violation: {context} stayed open past {timeout:.1f}s without EOF or RST"
        ) from exc
    except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError, OSError):
        return
    assert data == b"", (
        f"Kill-Switch violation: expected EOF on {context}, but received unexpected bytes {data!r}"
    )


def assert_proxy_probe_rejected_promptly(
    probe_fn: Any,
    *,
    forbidden_codes: tuple[int, ...] = (200,),
    context: str = "Kill-Switch probe",
) -> None:
    """Run a proxy probe and assert it hard-fails promptly (non-forbidden code or socket close/reset), NEVER timing out."""
    try:
        code, _ = probe_fn()
    except TimeoutError as exc:
        raise AssertionError(
            f"Kill-Switch violation: {context} timed out instead of failing promptly"
        ) from exc
    except (
        ConnectionResetError,
        BrokenPipeError,
        ConnectionRefusedError,
        ConnectionAbortedError,
        EOFError,
        OSError,
    ):
        return
    assert code not in forbidden_codes, (
        f"Kill-Switch violation: {context} returned forbidden status/reply code {code!r}"
    )


def extract_totp_entries(codes_resp: Any, profile_id: str) -> list[dict[str, Any]]:
    """Normalize `get_profile_totp_codes` response (`dict[pid -> list|dict]` or flat `list`) for `profile_id`."""
    if isinstance(codes_resp, dict):
        raw = codes_resp.get(profile_id)
        if raw is None:
            return []
        if isinstance(raw, dict):
            return [raw]
        if isinstance(raw, list):
            return list(raw)
        raise AssertionError(f"Unexpected TOTP value type for profile {profile_id}: {raw!r}")
    if isinstance(codes_resp, list):
        return [
            e
            for e in codes_resp
            if isinstance(e, dict) and (e.get("profile_id") in (None, profile_id))
        ]
    raise AssertionError(f"Unexpected get_profile_totp_codes response shape: {codes_resp!r}")


def flatten_json_keys(obj: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    """Recursively flatten nested JSON dicts into dotted key -> leaf value map."""
    out: dict[str, Any] = {}
    for k, v in obj.items():
        full = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict):
            out.update(flatten_json_keys(v, full))
        else:
            out[full] = v
    return out


def extract_bridge_port(capture: dict[str, Any], db_path: Path | None = None, profile_id: str | None = None) -> int:
    """Resolve the active loopback proxy bridge port from `user.js` or `profile_leases`."""
    ujs = capture.get("user_js_proxy") or {}
    port = ujs.get("http_port") or ujs.get("socks_port") or ujs.get("ssl_port")
    if port:
        return int(port)
    if db_path is not None and profile_id is not None:
        from harness.fs_sqlite import query_manager_db

        rows = query_manager_db(db_path, "SELECT bridge_port FROM profile_leases WHERE profile_id = ?", (profile_id,))
        if rows and rows[0][0]:
            return int(rows[0][0])
    raise AssertionError(f"No loopback bridge port found in user.js ({ujs!r}) or profile_leases")


def assert_hardware_keys_equal(cfg_before: dict[str, Any], cfg_after: dict[str, Any]) -> None:
    """Assert that 100% of pinned hardware fingerprint keys did not drift across kernel upgrade."""
    hardware_prefixes = (
        "webGl:",
        "webGl2:",
        "cpu:",
        "screen.",
        "window.",
        "AudioContext:",
        "mediaDevices:",
        "voices",
        "fonts",
        "input:",
    )
    hardware_exact = {
        "navigator.hardwareConcurrency",
        "navigator.maxTouchPoints",
        "navigator.platform",
        "navigator.oscpu",
    }
    keys = {
        k
        for k in (set(cfg_before.keys()) | set(cfg_after.keys()))
        if k in hardware_exact or k.startswith(hardware_prefixes)
    }
    assert keys, "Expected non-empty hardware fingerprint keys in CAMOU_CONFIG"
    for k in sorted(keys):
        assert cfg_before.get(k) == cfg_after.get(k), (
            f"Hardware drift detected on key {k!r}:\n  before={cfg_before.get(k)!r}\n  after={cfg_after.get(k)!r}"
        )

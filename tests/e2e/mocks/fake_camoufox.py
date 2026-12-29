"""Executable fake Camoufox kernel builder & runtime instrumentation harness.

100% Python 3.12 stdlib. Matches upstream `daijro/camoufox` archive layout:
  - Linux: `camoufox-bin` (executable 0o755), `properties.json`, `addons/UBO/manifest.json`,
    `fonts/groups.json`, `fonts/{win,mac,lin}/stub.ttf`, `fontconfig/{windows,macos,linux}/fonts.conf`
  - Windows: `camoufox.exe`, `properties.json`, `addons/UBO/manifest.json`, `fonts/stub.ttf`
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import zipfile
from pathlib import Path
from typing import Any, Iterable, Literal

from fixtures.rfc6238_vectors import PROPERTIES_V159_PATH

_FAKE_CAMOUFOX_SCRIPT_TEMPLATE = r'''#!/usr/bin/env python3
"""Fake Camoufox executable for opaque-box E2E runtime verification."""
import base64
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

KERNEL_VERSION = __KERNEL_VERSION__


def atomic_write_json(path: Path, data: dict) -> None:
    tmp = path.with_suffix(path.suffix + f".tmp.{os.getpid()}")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def parse_profile_dir(argv: list[str]) -> Path | None:
    for idx, arg in enumerate(argv):
        if arg in ("-profile", "--profile") and idx + 1 < len(argv):
            return Path(argv[idx + 1])
        if arg.startswith("--profile="):
            return Path(arg.split("=", 1)[1])
    return None


def collect_numbered_env(prefix: str) -> dict:
    # Detect all keys matching `<prefix>_<int>`
    numbered: dict[int, str] = {}
    for k, v in os.environ.items():
        if k.startswith(prefix + "_"):
            suffix = k[len(prefix) + 1 :]
            if suffix.isdigit():
                numbered[int(suffix)] = v
    indices = sorted(numbered.keys())
    chunks = []
    contiguous = bool(indices) and indices == list(range(1, len(indices) + 1))
    all_non_empty = True
    all_ascii = True
    all_utf8_valid = True
    reassembled_parts = []
    for idx in indices:
        val = numbered[idx]
        if not val:
            all_non_empty = False
        if not val.isascii():
            all_ascii = False
        try:
            encoded = val.encode("utf-8", errors="strict")
            utf8_valid = True
            safe_val = val
        except UnicodeEncodeError:
            encoded = val.encode("utf-8", errors="surrogateescape")
            utf8_valid = False
            all_utf8_valid = False
            safe_val = encoded.decode("utf-8", errors="replace")
        chunks.append(
            {
                "index": idx,
                "key": f"{prefix}_{idx}",
                "byte_len": len(encoded),
                "utf8_valid": utf8_valid,
                "value": safe_val,
            }
        )
        reassembled_parts.append(safe_val)
    reassembled = "".join(reassembled_parts)
    parsed = None
    parse_error = None
    if reassembled:
        try:
            parsed = json.loads(reassembled)
        except Exception as exc:
            parse_error = str(exc)
    return {
        "chunks": chunks,
        "indices": indices,
        "contiguous": contiguous and all_non_empty if indices else True,
        "all_non_empty": all_non_empty,
        "all_ascii": all_ascii,
        "all_utf8_valid": all_utf8_valid,
        "reassembled": reassembled,
        "parsed": parsed,
        "parse_error": parse_error,
    }


def parse_user_js_proxy(user_js_text: str) -> dict:
    def _str(key: str) -> str | None:
        matches = re.findall(rf'user_pref\(\s*"{re.escape(key)}"\s*,\s*"([^"]*)"\s*\)', user_js_text)
        return matches[-1] if matches else None

    def _int(key: str) -> int | None:
        matches = re.findall(rf'user_pref\(\s*"{re.escape(key)}"\s*,\s*(-?\d+)\s*\)', user_js_text)
        return int(matches[-1]) if matches else None

    def _bool(key: str) -> bool | None:
        matches = re.findall(rf'user_pref\(\s*"{re.escape(key)}"\s*,\s*(true|false)\s*\)', user_js_text)
        return (matches[-1] == "true") if matches else None

    return {
        "proxy_type": _int("network.proxy.type"),
        "http": _str("network.proxy.http"),
        "http_port": _int("network.proxy.http_port"),
        "ssl": _str("network.proxy.ssl"),
        "ssl_port": _int("network.proxy.ssl_port"),
        "socks": _str("network.proxy.socks"),
        "socks_port": _int("network.proxy.socks_port"),
        "socks_version": _int("network.proxy.socks_version"),
        "socks_remote_dns": _bool("network.proxy.socks_remote_dns"),
        "trr_mode": _int("network.trr.mode"),
    }


def run_http_proxy_probe(proxy_host: str, proxy_port: int, url: str) -> dict:
    try:
        with socket.create_connection((proxy_host, proxy_port), timeout=5.0) as s:
            s.settimeout(5.0)
            req = f"GET {url} HTTP/1.1\r\nHost: probe.local\r\nConnection: close\r\n\r\n".encode("ascii")
            s.sendall(req)
            chunks = []
            while True:
                data = s.recv(4096)
                if not data:
                    break
                chunks.append(data)
            raw = b"".join(chunks).decode("utf-8", errors="replace")
            status_line = raw.split("\r\n", 1)[0] if raw else ""
            status_code = 0
            parts = status_line.split(" ")
            if len(parts) >= 2 and parts[1].isdigit():
                status_code = int(parts[1])
            return {"ok": status_code == 200, "status_code": status_code, "raw_head": raw[:400]}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def run_connect_probe(proxy_host: str, proxy_port: int, target_host: str, target_port: int, payload: str = "PING hello\n") -> dict:
    try:
        with socket.create_connection((proxy_host, proxy_port), timeout=5.0) as s:
            s.settimeout(5.0)
            req = f"CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n\r\n".encode("ascii")
            s.sendall(req)
            resp = b""
            while b"\r\n\r\n" not in resp:
                c = s.recv(1024)
                if not c:
                    break
                resp += c
            line = resp.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
            if "200" not in line:
                return {"ok": False, "connect_status": line}
            s.sendall(payload.encode("utf-8"))
            echoed = s.recv(4096).decode("utf-8", errors="replace")
            return {"ok": bool(echoed), "connect_status": line, "echo": echoed}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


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


def run_socks5_probe(proxy_host: str, proxy_port: int, target_host: str, target_port: int, payload: str = "PING socks\n") -> dict:
    try:
        with socket.create_connection((proxy_host, proxy_port), timeout=5.0) as s:
            s.settimeout(5.0)
            s.sendall(b"\x05\x01\x00")
            greeting = _recv_exact(s, 2)
            if greeting != b"\x05\x00":
                return {"ok": False, "error": f"bad_greeting:{greeting!r}"}
            hb = target_host.encode("utf-8")
            req = b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack("!H", target_port)
            s.sendall(req)
            rep = _read_socks5_reply(s)
            if len(rep) < 4 or rep[0] != 0x05 or rep[1] != 0x00:
                return {"ok": False, "error": f"socks_rep:{rep!r}"}
            atyp = rep[3]
            expected_len = 10 if atyp == 0x01 else (22 if atyp == 0x04 else (7 + rep[4] if atyp == 0x03 and len(rep) >= 5 else -1))
            if len(rep) != expected_len:
                return {"ok": False, "error": f"truncated_socks_rep:{rep!r}"}
            s.sendall(payload.encode("utf-8"))
            echoed = s.recv(4096).decode("utf-8", errors="replace")
            return {"ok": bool(echoed), "echo": echoed}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def main() -> int:
    profile_dir = parse_profile_dir(sys.argv[1:])
    kernel_dir = Path(__file__).resolve().parent

    control = {}
    if profile_dir is not None:
        ctrl_path = profile_dir / "cfm_fake_control.json"
        if ctrl_path.is_file():
            try:
                control = json.loads(ctrl_path.read_text(encoding="utf-8"))
            except Exception:
                control = {}

    subchild = None
    subchild_pid = None
    if control.get("spawn_subchild"):
        subchild_ttl = max(1, int(control.get("max_lifetime_s", 30)))
        subchild = subprocess.Popen(
            [sys.executable, "-c", f"import time; time.sleep({subchild_ttl})"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        subchild_pid = subchild.pid

    user_js_path = (profile_dir / "user.js") if profile_dir is not None else None
    user_js_content = ""
    user_js_exists = False
    if user_js_path is not None and user_js_path.is_file():
        user_js_exists = True
        user_js_content = user_js_path.read_text(encoding="utf-8", errors="replace")

    fontconfig_path = os.environ.get("FONTCONFIG_FILE")
    fontconfig_content = None
    if fontconfig_path and Path(fontconfig_path).is_file():
        fontconfig_content = Path(fontconfig_path).read_text(encoding="utf-8", errors="replace")

    policies_candidates = [
        kernel_dir / "distribution" / "policies.json",
        (profile_dir / "distribution" / "policies.json") if profile_dir is not None else kernel_dir / "nonexistent",
    ]
    policies_json_exists = any(p.exists() for p in policies_candidates)

    capture = {
        "kernel_version": KERNEL_VERSION,
        "executable": str(Path(__file__).resolve()),
        "pid": os.getpid(),
        "ppid": os.getppid(),
        "pgid": os.getpgrp(),
        "subchild_pid": subchild_pid,
        "cwd": os.getcwd(),
        "argv": list(sys.argv),
        "started_at": time.time(),
        "env": {
            "MOZ_NEW_INSTANCE": os.environ.get("MOZ_NEW_INSTANCE"),
            "FONTCONFIG_FILE": fontconfig_path,
            "has_unindexed_camou_config": "CAMOU_CONFIG" in os.environ,
            "all_camou_keys": sorted(k for k in os.environ if k.startswith(("CAMOU_CONFIG", "CAMOU_PREFS"))),
        },
        "camou_config": collect_numbered_env("CAMOU_CONFIG"),
        "camou_prefs": collect_numbered_env("CAMOU_PREFS"),
        "user_js_exists": user_js_exists,
        "user_js_content": user_js_content,
        "user_js_proxy": parse_user_js_proxy(user_js_content) if user_js_exists else {},
        "policies_json_exists": policies_json_exists,
        "fontconfig_content": fontconfig_content,
    }

    if profile_dir is not None:
        profile_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_json(profile_dir / "cfm_capture.json", capture)

    def _handle_term(signum, _frame):
        # Intentionally do NOT call subchild.terminate() here when spawn_subchild is enabled:
        # real process-group termination (`killpg` / Job Object) delivers SIGTERM directly to
        # subchild, whereas a buggy single-PID kill leaves subchild alive so T1-124 catches it.
        if profile_dir is not None:
            atomic_write_json(
                profile_dir / "cfm_exit.json",
                {"signal": signum, "pid": os.getpid(), "exited_at": time.time()},
            )
        sys.exit(0)

    signal.signal(signal.SIGTERM, _handle_term)
    signal.signal(signal.SIGINT, _handle_term)

    # Optional proxy probe workflow
    probe_cfg = control.get("proxy_probe")
    if probe_cfg and profile_dir is not None:
        ujs = capture["user_js_proxy"]
        p_host = ujs.get("http") or ujs.get("socks") or "127.0.0.1"
        p_port = ujs.get("http_port") or ujs.get("socks_port")
        probe_res = {"proxy_host": p_host, "proxy_port": p_port, "results": []}
        if p_port:
            mode = probe_cfg.get("mode", "http")
            if mode == "http":
                probe_res["results"].append(run_http_proxy_probe(p_host, p_port, probe_cfg["url"]))
            elif mode == "connect":
                probe_res["results"].append(
                    run_connect_probe(p_host, p_port, probe_cfg["target_host"], int(probe_cfg["target_port"]))
                )
            elif mode == "socks5":
                socks_port = ujs.get("socks_port") or p_port
                probe_res["results"].append(
                    run_socks5_probe(p_host, socks_port, probe_cfg["target_host"], int(probe_cfg["target_port"]))
                )
            if probe_cfg.get("hold_tunnel_for_killswitch"):
                # Open keepalive tunnel, touch flag, wait for kill trigger, verify disconnect & failed reconnect
                t_host = probe_cfg["target_host"]
                t_port = int(probe_cfg["target_port"])
                try:
                    tsock = socket.create_connection((p_host, p_port), timeout=5.0)
                    tsock.settimeout(5.0)
                    tsock.sendall(f"CONNECT {t_host}:{t_port} HTTP/1.1\r\nHost: {t_host}:{t_port}\r\n\r\n".encode("ascii"))
                    head = b""
                    while b"\r\n\r\n" not in head:
                        c = tsock.recv(1024)
                        if not c:
                            break
                        head += c
                    tsock.sendall(b"PING before-kill\n")
                    before_reply = tsock.recv(1024).decode("utf-8", errors="replace")
                    probe_res["before_kill"] = before_reply
                    (profile_dir / "cfm_tunnel_ready.flag").write_text("ready", encoding="utf-8")
                    # Wait for disconnect (upstream kill) up to 10s
                    tsock.settimeout(0.2)
                    disconnected = False
                    deadline = time.monotonic() + 10.0
                    while time.monotonic() < deadline:
                        try:
                            tsock.sendall(b"PING alive\n")
                            d = tsock.recv(1024)
                            if not d:
                                disconnected = True
                                break
                        except socket.timeout:
                            continue
                        except OSError:
                            disconnected = True
                            break
                        time.sleep(0.05)
                    probe_res["tunnel_disconnected"] = disconnected
                    try:
                        tsock.close()
                    except OSError:
                        pass
                    probe_res["after_kill_reconnect"] = run_connect_probe(p_host, p_port, t_host, t_port)
                except Exception as exc:
                    probe_res["tunnel_error"] = f"{type(exc).__name__}: {exc}"
        atomic_write_json(profile_dir / "cfm_proxy_probe.json", probe_res)

    def _cleanup_subchild() -> None:
        if subchild is not None and subchild.poll() is None:
            try:
                subchild.terminate()
            except OSError:
                pass

    if "exit_code" in control:
        delay_ms = int(control.get("exit_after_ms", 0))
        if delay_ms > 0:
            time.sleep(delay_ms / 1000.0)
        _cleanup_subchild()
        return int(control["exit_code"])

    exit_on_file = control.get("exit_on_file")
    max_lifetime_s = float(control.get("max_lifetime_s", 120.0))
    deadline = time.monotonic() + max_lifetime_s
    while time.monotonic() < deadline:
        if exit_on_file and profile_dir is not None and (profile_dir / exit_on_file).exists():
            _cleanup_subchild()
            return 0
        time.sleep(0.05)

    _cleanup_subchild()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _render_fake_binary_source(version: str) -> bytes:
    return _FAKE_CAMOUFOX_SCRIPT_TEMPLATE.replace("__KERNEL_VERSION__", json.dumps(version)).encode("utf-8")


def _default_ubo_manifest() -> bytes:
    return json.dumps(
        {
            "manifest_version": 2,
            "name": "uBlock Origin",
            "version": "1.75.4",
            "browser_specific_settings": {"gecko": {"id": "uBlock0@raymondhill.net"}},
        },
        indent=2,
    ).encode("utf-8")


_OS_FONT_SPECS = (
    ("win", "windows"),
    ("mac", "macos"),
    ("lin", "linux"),
)


def _default_fonts_groups() -> bytes:
    return json.dumps(
        {
            "readBy": {
                "win": ["win"],
                "mac": ["mac"],
                "lin": ["lin"],
            }
        },
        indent=2,
    ).encode("utf-8")


def _default_fontconfig_xml(os_dir: str) -> bytes:
    return (
        '<?xml version="1.0"?>\n'
        "<fontconfig>\n"
        f"  <!-- Camoufox fake fontconfig for {os_dir} -->\n"
        "</fontconfig>\n"
    ).encode("utf-8")


def create_fake_kernel_dir(
    dest_dir: Path,
    *,
    version: str = "159.0-beta.43",
    properties_override: list[dict[str, Any]] | None = None,
    include_ubo: bool = True,
    padding_bytes: int = 0,
) -> Path:
    """Create an unpacked fake Camoufox kernel directory matching Linux upstream layout."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    bin_path = dest_dir / "camoufox-bin"
    bin_path.write_bytes(_render_fake_binary_source(version))
    os.chmod(bin_path, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)

    props_bytes = (
        json.dumps(properties_override, indent=2).encode("utf-8")
        if properties_override is not None
        else PROPERTIES_V159_PATH.read_bytes()
    )
    (dest_dir / "properties.json").write_bytes(props_bytes)

    if include_ubo:
        ubo_dir = dest_dir / "addons" / "UBO"
        ubo_dir.mkdir(parents=True, exist_ok=True)
        (ubo_dir / "manifest.json").write_bytes(_default_ubo_manifest())

    fonts_dir = dest_dir / "fonts"
    fonts_dir.mkdir(parents=True, exist_ok=True)
    (fonts_dir / "groups.json").write_bytes(_default_fonts_groups())
    for os_key, os_dir in _OS_FONT_SPECS:
        sub = fonts_dir / os_key
        sub.mkdir(parents=True, exist_ok=True)
        (sub / f"stub-{os_key}.ttf").write_bytes(b"\x00\x01\x00\x00" + os_key.encode("ascii") * 16)
        fc_dir = dest_dir / "fontconfig" / os_dir
        fc_dir.mkdir(parents=True, exist_ok=True)
        (fc_dir / "fonts.conf").write_bytes(_default_fontconfig_xml(os_dir))

    if padding_bytes > 0:
        # Deterministic pseudo-random-ish non-zero pattern so zip size is realistic for Range resume
        pattern = hashlib.sha256(f"camoufox-{version}".encode("utf-8")).digest()
        repeats = (padding_bytes // len(pattern)) + 1
        (dest_dir / "omni.ja").write_bytes((pattern * repeats)[:padding_bytes])

    return dest_dir


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_fake_kernel_zip(
    dest_zip: Path,
    *,
    version: str = "159.0-beta.43",
    platform: Literal["lin.x86_64", "win.x86_64"] = "lin.x86_64",
    padding_bytes: int = 262144,
    properties_override: list[dict[str, Any]] | None = None,
    include_ubo: bool = True,
    nested_root_dir: str | None = None,
    binary_stem: Literal["camoufox", "camoucat"] = "camoufox",
) -> tuple[Path, str]:
    """Build a valid Camoufox platform `.zip` preserving executable 0o755 mode on Linux.

    `binary_stem="camoucat"` mirrors upstream `daijro/camoucat` `>= v159.0-beta.45` archives
    (`camoucat-bin` / `camoucat.exe` plus `application.ini` `Vendor=Camoucat`); the default keeps the
    legacy `camoufox-bin` / `camoufox.exe` layout for regression coverage.

    Returns `(zip_path, sha256_hex)`.
    """
    dest_zip.parent.mkdir(parents=True, exist_ok=True)
    prefix = f"{nested_root_dir.strip('/')}/" if nested_root_dir else ""
    props_bytes = (
        json.dumps(properties_override, indent=2).encode("utf-8")
        if properties_override is not None
        else PROPERTIES_V159_PATH.read_bytes()
    )

    with zipfile.ZipFile(dest_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        if platform.startswith("lin"):
            zi = zipfile.ZipInfo(f"{prefix}{binary_stem}-bin")
            zi.create_system = 3  # Unix
            zi.external_attr = (0o100755 << 16)
            zf.writestr(zi, _render_fake_binary_source(version))
        else:
            zf.writestr(f"{prefix}{binary_stem}.exe", b"MZ" + _render_fake_binary_source(version))

        if binary_stem == "camoucat":
            zf.writestr(
                f"{prefix}application.ini",
                f"[App]\nVendor=Camoucat\nName=Camoucat\nRemotingName=camoucat\nVersion={version}\n".encode("utf-8"),
            )

        zf.writestr(f"{prefix}properties.json", props_bytes)
        if include_ubo:
            zf.writestr(f"{prefix}addons/UBO/manifest.json", _default_ubo_manifest())

        zf.writestr(f"{prefix}fonts/groups.json", _default_fonts_groups())
        for os_key, os_dir in _OS_FONT_SPECS:
            zf.writestr(
                f"{prefix}fonts/{os_key}/stub-{os_key}.ttf",
                b"\x00\x01\x00\x00" + os_key.encode("ascii") * 16,
            )
            zf.writestr(
                f"{prefix}fontconfig/{os_dir}/fonts.conf",
                _default_fontconfig_xml(os_dir),
            )

        if padding_bytes > 0:
            # Store incompressible deterministic bytes (ZIP_STORED) so archive is genuinely >= padding_bytes
            # for HTTP Range resume and download progress chunk testing.
            blocks = []
            block_idx = 0
            total = 0
            while total < padding_bytes:
                blk = hashlib.sha256(f"{version}:{platform}:{block_idx}".encode("utf-8")).digest()
                blocks.append(blk)
                total += len(blk)
                block_idx += 1
            raw_pad = b"".join(blocks)[:padding_bytes]
            pad_info = zipfile.ZipInfo(f"{prefix}omni.ja")
            pad_info.compress_type = zipfile.ZIP_STORED
            zf.writestr(pad_info, raw_pad)

    return dest_zip, _sha256_file(dest_zip)


def build_invalid_kernel_zip(dest_zip: Path) -> Path:
    """Build a valid ZIP archive lacking any Camoufox executable (`InvalidKernelArchive`)."""
    dest_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("README.md", b"Not a Camoufox binary archive\n")
        zf.writestr("properties.json", PROPERTIES_V159_PATH.read_bytes())
    return dest_zip


def build_zip_slip_zip(
    dest_zip: Path,
    *,
    evil_entries: Iterable[str] = ("../../evil_escape.txt",),
    include_valid_kernel_files: bool = True,
    version: str = "159.0-beta.43",
) -> tuple[Path, str]:
    """Build a malicious zip containing traversal / absolute / drive-letter paths.

    Returns `(zip_path, sha256_hex)`.
    """
    dest_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        if include_valid_kernel_files:
            zi = zipfile.ZipInfo("camoufox-bin")
            zi.create_system = 3
            zi.external_attr = 0o100755 << 16
            zf.writestr(zi, _render_fake_binary_source(version))
            zf.writestr("properties.json", PROPERTIES_V159_PATH.read_bytes())
        for entry in evil_entries:
            zf.writestr(entry, b"ZIP_SLIP_PAYLOAD\n")
    return dest_zip, _sha256_file(dest_zip)

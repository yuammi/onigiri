#!/usr/bin/env python3
"""Standalone self-verification suite for all E2E mocks, harnesses, builders, and Playwright.

Zero SUT dependency (`cfm-cli` and `apps/desktop` are NOT required).
Runnable via:
  - `python3 tests/e2e/run_e2e.py --selftest -v`
  - `pytest -c tests/e2e/pytest.ini -o python_files=selftest_*.py tests/e2e/selftest_mocks.py -v`
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

E2E_ROOT = Path(__file__).resolve().parent
if str(E2E_ROOT) not in sys.path:
    sys.path.insert(0, str(E2E_ROOT))

from harness._bootstrap import ensure_playwright_importable, ensure_pytest_importable  # noqa: E402

pytest = ensure_pytest_importable()
ensure_playwright_importable()

from fixtures.rfc6238_vectors import (  # noqa: E402
    ALL_55_ERROR_CODES,
    RFC6238_OFFICIAL_VECTORS,
    RFC6238_SEED_SHA1_BYTES,
    RFC6238_SEED_SHA256_BYTES,
    RFC6238_SEED_SHA512_BYTES,
    compute_totp,
    load_properties_v159,
)
from harness.cli_client import CfmCliClient, _validate_envelope, build_clean_env, resolve_cfm_cli_bin  # noqa: E402
from harness.fs_sqlite import (  # noqa: E402
    assert_no_plaintext_secrets,
    assert_no_plaintext_secrets_in_text,
    assert_posix_mode_0600,
    assert_vault_argon2id_params,
    build_firefox_cookies_db,
    build_malicious_cfmp,
    build_xpi,
    inspect_firefox_cookies_db,
    parse_cfmp,
    tamper_cfmp_byte,
)
from harness.mmdb_builder import (  # noqa: E402
    GeoIpCityEntry,
    MMDB_METADATA_MARKER,
    build_synthetic_geoip_mmdb,
    parse_and_lookup_mmdb,
)
from harness.scenarios import (  # noqa: E402
    assert_socket_cut_promptly,
    pid_is_alive,
    probe_socks5_through_proxy,
    wait_until,
)
from harness.ui_driver import UiSession  # noqa: E402
from mocks.echo_server import HttpEchoServer, TcpEchoServer  # noqa: E402
from mocks.fake_camoufox import (  # noqa: E402
    build_fake_kernel_zip,
    build_invalid_kernel_zip,
    build_zip_slip_zip,
    create_fake_kernel_dir,
)
from mocks.geoip_server import DE_BERLIN, GeoIpRouteConfig, MockGeoIpServer, US_NEW_YORK  # noqa: E402
from mocks.github_releases import MockGitHubReleasesServer  # noqa: E402
from mocks.http_proxy import MockHttpProxy  # noqa: E402
from mocks.socks5_proxy import MockSocks5Proxy  # noqa: E402


@pytest.mark.selftest
def test_selftest_01_echo_servers_http_and_tcp() -> None:
    """Verify HttpEchoServer (GET/POST/status/delay/ip) and TcpEchoServer (PING/PONG/WHOAMI)."""
    with HttpEchoServer() as http_echo, TcpEchoServer() as tcp_echo:
        # HTTP GET & POST
        with urllib.request.urlopen(f"{http_echo.base_url}/echo?x=1", timeout=5) as r:
            body = json.loads(r.read().decode("utf-8"))
            assert r.status == 200
            assert body["method"] == "GET"
            assert body["path"] == "/echo?x=1"

        req = urllib.request.Request(
            f"{http_echo.base_url}/submit", data=b"hello-world", method="POST"
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            body = json.loads(r.read().decode("utf-8"))
            assert body["body"] == "hello-world"

        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"{http_echo.base_url}/status/418", timeout=5)
        assert exc_info.value.code == 418

        t0 = time.monotonic()
        with urllib.request.urlopen(f"{http_echo.base_url}/delay/120", timeout=5) as r:
            assert r.status == 200
        assert (time.monotonic() - t0) >= 0.10

        # Raw TCP echo keepalive
        with socket.create_connection((tcp_echo.host, tcp_echo.port), timeout=5) as s:
            s.sendall(b"PING first\n")
            assert s.recv(1024) == b"PONG first\n"
            s.sendall(b"WHOAMI\n")
            assert s.recv(1024).startswith(b"PEER=127.0.0.1:")
        assert tcp_echo.connections_accepted == 1


@pytest.mark.selftest
def test_selftest_02_http_proxy_auth_forward_connect_and_killswitch() -> None:
    """Verify MockHttpProxy: 407 auth, Basic plain forward, CONNECT + domain_map, Kill-Switch controls."""
    with HttpEchoServer() as echo, TcpEchoServer() as tcp_echo:
        with MockHttpProxy(
            username="alice",
            password="secret",
            domain_map={"echo.camoufox.test": "127.0.0.1"},
        ) as proxy:
            # 1. Missing auth -> 407
            with socket.create_connection((proxy.host, proxy.port), timeout=5) as s:
                s.sendall(f"GET http://echo.camoufox.test:{echo.port}/noauth HTTP/1.1\r\nHost: echo.camoufox.test\r\n\r\n".encode())
                resp = s.recv(4096)
                assert b"407 Proxy Authentication Required" in resp
            assert proxy.auth_failures == 1

            # 2. Valid Basic Auth plain HTTP forward (strips Proxy-Authorization)
            tok = base64.b64encode(b"alice:secret").decode("ascii")
            with socket.create_connection((proxy.host, proxy.port), timeout=5) as s:
                raw = (
                    f"GET http://echo.camoufox.test:{echo.port}/hello HTTP/1.1\r\n"
                    f"Host: echo.camoufox.test:{echo.port}\r\n"
                    f"Proxy-Authorization: Basic {tok}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                s.sendall(raw)
                resp_bytes = b""
                while True:
                    c = s.recv(4096)
                    if not c:
                        break
                    resp_bytes += c
            assert b"200 OK" in resp_bytes
            _, _, body_b = resp_bytes.partition(b"\r\n\r\n")
            parsed = json.loads(body_b.decode("utf-8"))
            assert "Proxy-Authorization" not in parsed["headers"]
            assert proxy.saw_credentials[-1] == ("alice", "secret")

            # 3. CONNECT tunnel + domain_map + drop_active_tunnels()
            tsock = socket.create_connection((proxy.host, proxy.port), timeout=5)
            tsock.settimeout(5)
            tsock.sendall(
                f"CONNECT echo.camoufox.test:{tcp_echo.port} HTTP/1.1\r\n"
                f"Host: echo.camoufox.test:{tcp_echo.port}\r\n"
                f"Proxy-Authorization: Basic {tok}\r\n\r\n".encode("ascii")
            )
            assert b"200 Connection Established" in tsock.recv(1024)
            tsock.sendall(b"PING tunnel\n")
            assert tsock.recv(1024) == b"PONG tunnel\n"
            assert proxy.active_tunnel_count == 1

            dropped = proxy.drop_active_tunnels(rst=True)
            assert dropped == 1
            # Socket MUST see EOF or RST promptly (NEVER swallow TimeoutError)
            try:
                assert_socket_cut_promptly(tsock, timeout=2.0, context="selftest_02 HTTP CONNECT tunnel after drop_active_tunnels")
            finally:
                tsock.close()

            # S1 negative proof: assert_socket_cut_promptly fails loudly if a socket stays open
            s_a, s_b = socket.socketpair()
            try:
                with pytest.raises(AssertionError, match="Kill-Switch violation"):
                    assert_socket_cut_promptly(s_a, timeout=0.15, context="hanging socketpair")
            finally:
                s_a.close()
                s_b.close()

            # 3b. Plain HTTP slow forward registers in ActiveTunnelRegistry & aborts immediately on drop_active_tunnels(rst=True)
            fwd_result: dict[str, object] = {}

            def _slow_plain_http() -> None:
                try:
                    with socket.create_connection((proxy.host, proxy.port), timeout=5) as s_slow:
                        s_slow.settimeout(6.0)
                        s_slow.sendall(
                            (
                                f"GET http://echo.camoufox.test:{echo.port}/delay/5000 HTTP/1.1\r\n"
                                f"Host: echo.camoufox.test:{echo.port}\r\n"
                                f"Proxy-Authorization: Basic {tok}\r\n"
                                f"Connection: close\r\n\r\n"
                            ).encode("ascii")
                        )
                        chunks = []
                        while True:
                            c = s_slow.recv(4096)
                            if not c:
                                break
                            chunks.append(c)
                        fwd_result["bytes"] = b"".join(chunks)
                except OSError as exc:
                    fwd_result["error"] = type(exc).__name__

            t_slow = threading.Thread(target=_slow_plain_http, daemon=True)
            t_slow.start()
            wait_until(lambda: proxy.active_tunnel_count == 1, timeout=2.0, msg="plain-HTTP active tunnel registration")
            t0 = time.monotonic()
            assert proxy.drop_active_tunnels(rst=True) == 1
            t_slow.join(timeout=2.0)
            elapsed = time.monotonic() - t0
            assert not t_slow.is_alive(), "Plain-HTTP forward thread hung past drop_active_tunnels!"
            assert elapsed < 1.0, f"Plain-HTTP forward took {elapsed:.2f}s to abort (expected <1.0s)"
            assert b"200 OK" not in (fwd_result.get("bytes") or b"")
            wait_until(lambda: proxy.active_tunnel_count == 0, timeout=1.0, msg="plain-HTTP tunnel unregister")

            # 4. reject_new("502")
            proxy.reject_new("502")
            with socket.create_connection((proxy.host, proxy.port), timeout=5) as s:
                s.sendall(
                    f"CONNECT echo.camoufox.test:{tcp_echo.port} HTTP/1.1\r\n"
                    f"Proxy-Authorization: Basic {tok}\r\n\r\n".encode("ascii")
                )
                assert b"502 Bad Gateway" in s.recv(1024)

            # 5. set_unreachable() -> ECONNREFUSED
            dead_port = proxy.port
            proxy.set_unreachable()
            with pytest.raises(OSError):
                socket.create_connection(("127.0.0.1", dead_port), timeout=2)


@pytest.mark.selftest
def test_selftest_03_socks5_proxy_rfc1928_rfc1929_domain_atyp_and_killswitch() -> None:
    """Verify MockSocks5Proxy: RFC 1929 auth, ATYP=0x03 DOMAINNAME remote DNS, and Kill-Switch."""
    with TcpEchoServer() as tcp_echo:
        with MockSocks5Proxy(
            username="suser",
            password="spass",
            domain_map={"remote.camoufox.test": "127.0.0.1"},
        ) as socks:
            # 1. Bad password -> 0x01 0x01
            with socket.create_connection((socks.host, socks.port), timeout=5) as s:
                s.sendall(b"\x05\x01\x02")
                assert s.recv(2) == b"\x05\x02"
                s.sendall(b"\x01\x05suser\x05wrong")
                assert s.recv(2) == b"\x01\x01"
            assert socks.auth_failures == 1

            # 2. Valid auth + ATYP=0x03 DOMAINNAME
            tsock = socket.create_connection((socks.host, socks.port), timeout=5)
            tsock.settimeout(5)
            tsock.sendall(b"\x05\x01\x02")
            assert tsock.recv(2) == b"\x05\x02"
            tsock.sendall(b"\x01\x05suser\x05spass")
            assert tsock.recv(2) == b"\x01\x00"
            dom = b"remote.camoufox.test"
            tsock.sendall(b"\x05\x01\x00\x03" + bytes([len(dom)]) + dom + struct.pack("!H", tcp_echo.port))
            rep = tsock.recv(10)
            assert rep[:2] == b"\x05\x00"
            assert socks.saw_domain_atyp is True
            assert ("remote.camoufox.test", tcp_echo.port) in socks.domain_targets

            tsock.sendall(b"PING socks-ok\n")
            assert tsock.recv(1024) == b"PONG socks-ok\n"
            assert socks.drop_active_tunnels(rst=True) == 1
            tsock.close()

            # 3. Runtime set_auth_failure(True) rejects even valid creds
            socks.set_auth_failure(True)
            with socket.create_connection((socks.host, socks.port), timeout=5) as s:
                s.sendall(b"\x05\x01\x02")
                assert s.recv(2) == b"\x05\x02"
                s.sendall(b"\x01\x05suser\x05spass")
                assert s.recv(2) == b"\x01\x01"

            # 4. set_unreachable() -> ECONNREFUSED
            dead_port = socks.port
            socks.set_unreachable()
            with pytest.raises(OSError):
                socket.create_connection(("127.0.0.1", dead_port), timeout=2)

            # 5. Verify probe_socks5_through_proxy RFC 1928 exact framing on fragmented IPv6 ATYP=0x04 (22-byte) reply
            srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv_sock.bind(("127.0.0.1", 0))
            srv_sock.listen(1)
            v6_port = srv_sock.getsockname()[1]

            def _v6_socks_stub() -> None:
                try:
                    conn, _ = srv_sock.accept()
                    with conn:
                        conn.settimeout(3.0)
                        conn.recv(3)
                        conn.sendall(b"\x05\x00")
                        conn.recv(256)
                        # Fragmented 22-byte ATYP=0x04 (IPv6 ::1 + port 443) reply
                        rep_v6 = b"\x05\x00\x00\x04" + (b"\x00" * 15 + b"\x01") + struct.pack("!H", 443)
                        conn.sendall(rep_v6[:3])
                        time.sleep(0.02)
                        conn.sendall(rep_v6[3:])
                        data = conn.recv(1024)
                        if data == b"PING v6\n":
                            conn.sendall(b"PONG v6\n")
                finally:
                    srv_sock.close()

            t_v6 = threading.Thread(target=_v6_socks_stub, daemon=True)
            t_v6.start()
            rep_code, echoed = probe_socks5_through_proxy("127.0.0.1", v6_port, "v6.camoufox.test", 443, b"PING v6\n")
            t_v6.join(timeout=3.0)
            assert rep_code == 0 and echoed == b"PONG v6\n"


@pytest.mark.selftest
def test_selftest_04_geoip_server_fallback_and_proxy_only_routing() -> None:
    """Verify MockGeoIpServer multi-route fallback, fault modes, and proxy-only synthetic hostname."""
    with MockGeoIpServer() as geo:
        geo.add_route("/fail500", GeoIpRouteConfig(mode="status", status_code=500))
        geo.add_route("/badjson", GeoIpRouteConfig(mode="invalid_json"))
        geo.add_route("/berlin", DE_BERLIN)
        geo.add_route("/ny", US_NEW_YORK)

        with pytest.raises(urllib.error.HTTPError) as e500:
            urllib.request.urlopen(geo.url("/fail500"), timeout=5)
        assert e500.value.code == 500

        with urllib.request.urlopen(geo.url("/badjson"), timeout=5) as r:
            with pytest.raises(json.JSONDecodeError):
                json.loads(r.read().decode("utf-8"))

        # Proxy-only synthetic host fails direct DNS, succeeds strictly via MockHttpProxy domain_map
        proxy_only = geo.proxy_only_url("/berlin", synthetic_host="geoip.camoufox.test")
        with MockHttpProxy(domain_map={"geoip.camoufox.test": "127.0.0.1"}) as proxy:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy.proxy_url}))
            with opener.open(proxy_only, timeout=5) as r:
                data = json.loads(r.read().decode("utf-8"))
            assert data["country"] == "DE"
            assert data["timezone"] == "Europe/Berlin"
            assert proxy.request_count == 1


@pytest.mark.selftest
def test_selftest_05_github_releases_traps_range_resume_corrupt_and_zipslip(tmp_path: Path) -> None:
    """Verify MockGitHubReleasesServer traps, native digest, Range 206 resume, corrupt SHA, and zip-slip."""
    with MockGitHubReleasesServer(work_dir=tmp_path / "gh", padding_bytes=65536) as gh:
        with urllib.request.urlopen(f"{gh.base_url}/repos/daijro/camoufox/releases", timeout=5) as r:
            releases = json.loads(r.read().decode("utf-8"))
        tags = {rel["tag_name"] for rel in releases}
        assert {"font-bundle-v4", "font-bundle-v1", "v160.0-draft.1", "v159.0-beta.43", "v158.0.1-beta.41"} <= tags

        # Verify font-bundle-v1 contains the critical camoufox zip decoy!
        fb1 = next(rel for rel in releases if rel["tag_name"] == "font-bundle-v1")
        assert any(a["name"].startswith("camoufox-") and a["name"].endswith(".zip") for a in fb1["assets"])

        # Verify v159 native digest + manifest.json
        v159 = next(rel for rel in releases if rel["tag_name"] == "v159.0-beta.43")
        lin_asset = next(a for a in v159["assets"] if a["name"] == "camoufox-159.0-beta.43-lin.x86_64.zip")
        assert lin_asset["digest"].startswith("sha256:")
        expected_sha = lin_asset["digest"].split(":", 1)[1]
        expected_size = lin_asset["size"]

        # Interrupt after 20_000 bytes, then resume with Range: bytes=20000- -> 206 Partial Content
        gh.interrupt_after_bytes(lin_asset["name"], 20000, times=1)
        import http.client

        part1 = b""
        try:
            with urllib.request.urlopen(lin_asset["browser_download_url"], timeout=5) as r:
                part1 = r.read()
        except http.client.IncompleteRead as exc:
            part1 = exc.partial
        assert len(part1) == 20000

        req2 = urllib.request.Request(
            lin_asset["browser_download_url"], headers={"Range": f"bytes={len(part1)}-"}
        )
        with urllib.request.urlopen(req2, timeout=5) as r2:
            assert r2.status == 206
            part2 = r2.read()
        reassembled = part1 + part2
        assert len(reassembled) == expected_size
        assert hashlib.sha256(reassembled).hexdigest() == expected_sha
        assert len(gh.range_requests_seen) == 1

        # Corrupt checksum advertises zeroed digest
        gh.set_corrupt_checksum(lin_asset["name"], True)
        with urllib.request.urlopen(f"{gh.base_url}/repos/daijro/camoufox/releases", timeout=5) as r:
            rels2 = json.loads(r.read().decode("utf-8"))
        lin2 = next(
            a for rel in rels2 if rel["tag_name"] == "v159.0-beta.43" for a in rel["assets"] if a["name"] == lin_asset["name"]
        )
        assert lin2["digest"] == "sha256:" + ("0" * 64)
        gh.set_corrupt_checksum(lin_asset["name"], False)

        # Zip-slip swap updates digest to match malicious zip
        evil_sha = gh.replace_asset_with_zip_slip("v158.0.1-beta.41", "camoufox-158.0.1-beta.41-lin.x86_64.zip")
        assert len(evil_sha) == 64

        # Both base-URL mirror and URL-prefix mirror styles work seamlessly
        mirror_base = gh.mirror_url("/mirror")
        for api_url in (
            f"{mirror_base}/repos/daijro/camoufox/releases",
            f"{mirror_base}/https://api.github.com/repos/daijro/camoufox/releases",
            f"{gh.base_url}/https://api.github.com/repos/daijro/camoufox/releases",
        ):
            with urllib.request.urlopen(api_url, timeout=5) as rm:
                m_rels = json.loads(rm.read().decode("utf-8"))
            assert any(rel["tag_name"] == "v159.0-beta.43" for rel in m_rels)

        # URL-prefix asset download (both upstream github.com URL and double-wrapped browser_download_url)
        prefixed_dl = f"{mirror_base}/https://github.com/daijro/camoufox/releases/download/v159.0-beta.43/{lin_asset['name']}"
        with urllib.request.urlopen(prefixed_dl, timeout=5) as rdl:
            dl_bytes = rdl.read()
        assert hashlib.sha256(dl_bytes).hexdigest() == expected_sha

        double_wrapped_dl = f"{mirror_base}/{mirror_base}/releases/download/v159.0-beta.43/{lin_asset['name']}"
        with urllib.request.urlopen(double_wrapped_dl, timeout=5) as rdl2:
            dl_bytes2 = rdl2.read()
        assert hashlib.sha256(dl_bytes2).hexdigest() == expected_sha


@pytest.mark.selftest
def test_selftest_06_fake_camoufox_capture_utf8_chunks_signal_and_crash(tmp_path: Path) -> None:
    """Verify fake camoufox-bin captures multi-chunk UTF-8 CAMOU_CONFIG, pure-ASCII CAMOU_PREFS, SIGTERM, and crash."""
    kdir = create_fake_kernel_dir(tmp_path / "kernel", version="159.0-beta.43")
    zip_path, sha = build_fake_kernel_zip(tmp_path / "k.zip", version="159.0-beta.43", padding_bytes=4096)
    assert zip_path.is_file() and len(sha) == 64
    assert build_invalid_kernel_zip(tmp_path / "bad.zip").is_file()
    slip_zip, _ = build_zip_slip_zip(tmp_path / "slip.zip")
    with zipfile.ZipFile(slip_zip) as zf:
        assert "../../evil_escape.txt" in zf.namelist()

    prof_dir = tmp_path / "prof"
    prof_dir.mkdir()
    (prof_dir / "user.js").write_text(
        'user_pref("network.proxy.type", 0);\n'
        'user_pref("network.proxy.http_port", 9999);\n'
        'user_pref("network.proxy.socks_remote_dns", false);\n'
        'user_pref("network.proxy.type", 1);\n'
        'user_pref("network.proxy.http", "127.0.0.1");\n'
        'user_pref("network.proxy.http_port", 18080);\n'
        'user_pref("network.proxy.socks_remote_dns", true);\n',
        encoding="utf-8",
    )
    payload_str = json.dumps({"note": "中文🦊测试", "timezone": "America/New_York"}, ensure_ascii=False)
    half = len(payload_str) // 2
    env = dict(os.environ)
    env["MOZ_NEW_INSTANCE"] = "1"
    env["CAMOU_CONFIG_1"] = payload_str[:half]
    env["CAMOU_CONFIG_2"] = payload_str[half:]
    env["CAMOU_PREFS_1"] = json.dumps({"intl.locale.requested": "zh-CN"}, ensure_ascii=True)

    proc = subprocess.Popen(
        [str(kdir / "camoufox-bin"), "-profile", str(prof_dir), "-new-instance", "-no-remote", "https://example.com"],
        env=env,
        start_new_session=True,
    )
    try:
        cap_file = prof_dir / "cfm_capture.json"
        deadline = time.monotonic() + 5.0
        while not cap_file.is_file() and time.monotonic() < deadline:
            time.sleep(0.05)
        cap = json.loads(cap_file.read_text(encoding="utf-8"))
        assert cap["kernel_version"] == "159.0-beta.43"
        assert cap["env"]["MOZ_NEW_INSTANCE"] == "1"
        assert cap["camou_config"]["contiguous"] is True
        assert cap["camou_config"]["parsed"]["note"] == "中文🦊测试"
        assert cap["camou_prefs"]["all_ascii"] is True
        assert cap["policies_json_exists"] is False
        # L1 proof: last-match-wins user.js parsing
        assert cap["user_js_proxy"]["proxy_type"] == 1
        assert cap["user_js_proxy"]["http_port"] == 18080
        assert cap["user_js_proxy"]["socks_remote_dns"] is True

        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=5) == 0
        assert (prof_dir / "cfm_exit.json").is_file()
    finally:
        if proc.poll() is None:
            proc.kill()

    # Deterministic crash control
    (prof_dir / "cfm_fake_control.json").write_text(json.dumps({"exit_code": 42, "exit_after_ms": 50}), encoding="utf-8")
    res = subprocess.run([str(kdir / "camoufox-bin"), "-profile", str(prof_dir)], env=env, timeout=5, check=False)
    assert res.returncode == 42

    # DEFECT-1 proof: single-PID SIGTERM must NOT kill subchild (so T1-124 catches broken single-PID kill),
    # whereas os.killpg(pgid, SIGTERM) terminates BOTH main PID and subchild.
    pg_prof1 = tmp_path / "prof_pg_single"
    pg_prof1.mkdir()
    (pg_prof1 / "cfm_fake_control.json").write_text(
        json.dumps({"spawn_subchild": True, "max_lifetime_s": 15}), encoding="utf-8"
    )
    p_single = subprocess.Popen(
        [str(kdir / "camoufox-bin"), "-profile", str(pg_prof1)], env=env, start_new_session=True
    )
    sub_pid1: int | None = None
    try:
        cap1 = wait_until(
            lambda: json.loads((pg_prof1 / "cfm_capture.json").read_text(encoding="utf-8"))
            if (pg_prof1 / "cfm_capture.json").is_file()
            else None,
            timeout=5.0,
            msg="single-PID capture",
        )
        sub_pid1 = int(cap1["subchild_pid"])
        assert cap1["pgid"] == cap1["pid"]
        assert pid_is_alive(p_single.pid) and pid_is_alive(sub_pid1)
        os.kill(p_single.pid, signal.SIGTERM)  # Single-PID kill (NO killpg!)
        assert p_single.wait(timeout=5) == 0
        time.sleep(0.15)
        assert pid_is_alive(sub_pid1) is True, "Bug: _handle_term masked single-PID kill by terminating subchild!"
    finally:
        if p_single.poll() is None:
            p_single.kill()
        if sub_pid1 is not None and pid_is_alive(sub_pid1):
            try:
                os.kill(sub_pid1, signal.SIGTERM)
            except ProcessLookupError:
                pass
            wait_until(lambda: not pid_is_alive(sub_pid1), timeout=3.0, msg="subchild1 cleanup")

    pg_prof2 = tmp_path / "prof_pg_killpg"
    pg_prof2.mkdir()
    (pg_prof2 / "cfm_fake_control.json").write_text(
        json.dumps({"spawn_subchild": True, "max_lifetime_s": 15}), encoding="utf-8"
    )
    p_grp = subprocess.Popen(
        [str(kdir / "camoufox-bin"), "-profile", str(pg_prof2)], env=env, start_new_session=True
    )
    sub_pid2: int | None = None
    try:
        cap2 = wait_until(
            lambda: json.loads((pg_prof2 / "cfm_capture.json").read_text(encoding="utf-8"))
            if (pg_prof2 / "cfm_capture.json").is_file()
            else None,
            timeout=5.0,
            msg="killpg capture",
        )
        sub_pid2 = int(cap2["subchild_pid"])
        assert pid_is_alive(p_grp.pid) and pid_is_alive(sub_pid2)
        os.killpg(int(cap2["pgid"]), signal.SIGTERM)  # Real process-group termination
        assert p_grp.wait(timeout=5) == 0
        wait_until(lambda: not pid_is_alive(sub_pid2), timeout=3.0, msg="killpg subchild exit")
    finally:
        if p_grp.poll() is None:
            os.killpg(p_grp.pid, signal.SIGKILL)
        if sub_pid2 is not None and pid_is_alive(sub_pid2):
            try:
                os.kill(sub_pid2, signal.SIGKILL)
            except ProcessLookupError:
                pass

    # DEFECT-2 proof: mid-UTF-8 4-byte emoji split across CAMOU_CONFIG_1/2 records utf8_valid=False cleanly
    bad_utf8_prof = tmp_path / "prof_bad_utf8"
    bad_utf8_prof.mkdir()
    (bad_utf8_prof / "cfm_fake_control.json").write_text(json.dumps({"exit_code": 0}), encoding="utf-8")
    bad_env = {k: v for k, v in env.items() if not k.startswith("CAMOU_CONFIG")}
    bad_env["CAMOU_CONFIG_1"] = os.fsdecode(b'{"emoji":"\xf0\x9f')
    bad_env["CAMOU_CONFIG_2"] = os.fsdecode(b'\xa6\x8a"}')
    res_bad = subprocess.run(
        [str(kdir / "camoufox-bin"), "-profile", str(bad_utf8_prof)], env=bad_env, timeout=5, check=False
    )
    assert res_bad.returncode == 0
    cap_bad = json.loads((bad_utf8_prof / "cfm_capture.json").read_text(encoding="utf-8"))
    assert cap_bad["camou_config"]["all_utf8_valid"] is False
    assert cap_bad["camou_config"]["chunks"][0]["utf8_valid"] is False
    assert cap_bad["camou_config"]["chunks"][0]["byte_len"] == 12
    assert cap_bad["camou_config"]["chunks"][1]["utf8_valid"] is False
    assert cap_bad["camou_config"]["chunks"][1]["byte_len"] == 4


@pytest.mark.selftest
def test_selftest_07_fs_sqlite_cookies_cfmp_xpi_secret_scanner_and_vectors(tmp_path: Path) -> None:
    """Verify Firefox moz_cookies v17/v15/v10, ONIP\\x01 parser/tamperer, .xpi builder, secret scanner, RFC6238 & v159 props."""
    # 1. Firefox v17, v15, v10 cookies builders & inspector
    c17 = build_firefox_cookies_db(
        tmp_path / "c17.sqlite", version=17, rows=[{"host": ".google.com", "name": "SID", "value": "v17"}]
    )
    snap17 = inspect_firefox_cookies_db(c17)
    assert snap17.user_version == 17
    assert "updateTime" in snap17.columns and "baseDomain" not in snap17.columns and "rawSameSite" not in snap17.columns
    assert snap17.rows[0]["expiry"] > 1_700_000_000_000

    c15 = build_firefox_cookies_db(
        tmp_path / "c15.sqlite", version=15, rows=[{"host": ".google.com", "name": "SID", "value": "v15"}]
    )
    snap15 = inspect_firefox_cookies_db(c15)
    assert snap15.user_version == 15 and "updateTime" not in snap15.columns and snap15.rows[0]["expiry"] < 10**11

    c10 = build_firefox_cookies_db(
        tmp_path / "c10.sqlite", version=10, rows=[{"host": ".google.com", "name": "SID", "value": "v10"}]
    )
    snap10 = inspect_firefox_cookies_db(c10)
    assert snap10.user_version == 10 and "baseDomain" in snap10.columns and "rawSameSite" in snap10.columns

    # 2. ONIP\x01 plaintext + encrypted + tamper
    cfmp_plain = build_malicious_cfmp(tmp_path / "plain.onp")
    parsed_plain = parse_cfmp(cfmp_plain)
    assert parsed_plain.mode == 0x00 and parsed_plain.manifest is not None

    fake_enc = tmp_path / "enc.onp"
    fake_enc.write_bytes(
        b"ONIP\x01\x01" + (b"\x11" * 16) + struct.pack("<III", 65536, 3, 4) + (b"\x22" * 24) + (b"\x33" * 48)
    )
    parsed_enc = parse_cfmp(fake_enc)
    assert parsed_enc.mode == 0x01
    assert (parsed_enc.argon2_m_kib, parsed_enc.argon2_t, parsed_enc.argon2_p) == (65536, 3, 4)
    tampered = tamper_cfmp_byte(fake_enc, tmp_path / "enc_bad.onp")
    assert tampered.read_bytes()[-1] != fake_enc.read_bytes()[-1]

    # 3. XPI builder
    xpi = build_xpi(
        tmp_path / "loc.xpi",
        manifest={
            "manifest_version": 3,
            "name": "__MSG_extName__",
            "version": "1.0.0",
            "default_locale": "en",
            "browser_specific_settings": {"gecko": {"id": "loc@test.dev"}},
        },
        locales={"en": {"extName": {"message": "Localized Helper"}}},
    )
    with zipfile.ZipFile(xpi) as zf:
        assert "manifest.json" in zf.namelist() and "_locales/en/messages.json" in zf.namelist()

    # 4. Secret scanner & POSIX 0600 check
    secret_file = tmp_path / "leak.log"
    secret_file.write_text("clean log line", encoding="utf-8")
    assert_no_plaintext_secrets([secret_file], ["CANARY_SECRET_999"])
    secret_file.write_bytes(b"oops " + base64.b64encode(b"CANARY_SECRET_999"))
    with pytest.raises(AssertionError, match="SECRET LEAK DETECTED"):
        assert_no_plaintext_secrets([secret_file], ["CANARY_SECRET_999"])

    key_file = tmp_path / "vault.key"
    key_file.write_bytes(b"\x00" * 32)
    os.chmod(key_file, 0o600)
    assert_posix_mode_0600(key_file)

    # B4 & S2 proof: assert_no_plaintext_secrets enforces per-target non-emptiness & stderr scanner works
    clean_file = tmp_path / "clean.log"
    clean_file.write_text("harmless output\n", encoding="utf-8")
    empty_dir = tmp_path / "empty_scan_dir"
    empty_dir.mkdir()
    with pytest.raises(AssertionError, match="scanned 0 files"):
        assert_no_plaintext_secrets([empty_dir], ["CANARY_SECRET_999"])
    with pytest.raises(AssertionError, match="scanned 0 files"):
        assert_no_plaintext_secrets([clean_file, empty_dir], ["CANARY_SECRET_999"])
    with pytest.raises(AssertionError, match="scanned 0 files"):
        assert_no_plaintext_secrets([tmp_path / "does_not_exist_dir"], ["CANARY_SECRET_999"])
    zero_file = tmp_path / "zero.log"
    zero_file.write_bytes(b"")
    with pytest.raises(AssertionError, match="0 bytes"):
        assert_no_plaintext_secrets([zero_file], ["CANARY_SECRET_999"])
    assert_no_plaintext_secrets([empty_dir], ["CANARY_SECRET_999"], require_non_empty=False)

    assert_no_plaintext_secrets_in_text("clean stderr line", ["CANARY_99"], context="stderr")
    with pytest.raises(AssertionError, match="SECRET LEAK DETECTED"):
        assert_no_plaintext_secrets_in_text("err: CANARY_99", ["CANARY_99"], context="stderr")

    # B7 proof: assert_vault_argon2id_params validates exact numeric (65536, 3, 4) and rejects weak/decoy metadata
    meta_nested = tmp_path / "vault_nested.meta.json"
    meta_nested.write_text(
        json.dumps({"mode": "MasterPassword", "kdf": {"algorithm": "argon2id", "m_kib": 65536, "t": 3, "p": 4}}),
        encoding="utf-8",
    )
    assert assert_vault_argon2id_params(meta_nested)["mode"] == "MasterPassword"

    meta_flat = tmp_path / "vault_flat.meta.json"
    meta_flat.write_text(
        json.dumps({"mode": "MasterPassword", "argon2_m_kib": 65536, "argon2_t": 3, "argon2_p": 4}),
        encoding="utf-8",
    )
    assert assert_vault_argon2id_params(meta_flat)["argon2_m_kib"] == 65536

    meta_weak = tmp_path / "vault_weak.meta.json"
    meta_weak.write_text(
        json.dumps(
            {
                "mode": "MasterPassword",
                "salt": "decoy_65536_3_4",
                "kdf": {"algorithm": "argon2id", "m_kib": 65536, "t": 1, "p": 1},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(AssertionError, match="Argon2id parameter mismatch"):
        assert_vault_argon2id_params(meta_weak)

    meta_missing = tmp_path / "vault_missing.meta.json"
    meta_missing.write_text(json.dumps({"mode": "MasterPassword", "salt": "65536_3_4"}), encoding="utf-8")
    with pytest.raises(AssertionError, match="Missing structured numeric Argon2id"):
        assert_vault_argon2id_params(meta_missing)

    # 5. Official RFC 6238 vectors & properties_v159.json counts & 55 ErrorCodes
    seeds = {"SHA1": RFC6238_SEED_SHA1_BYTES, "SHA256": RFC6238_SEED_SHA256_BYTES, "SHA512": RFC6238_SEED_SHA512_BYTES}
    for ts, algo, expected in RFC6238_OFFICIAL_VECTORS:
        assert compute_totp(seeds[algo], ts, period=30, digits=8, algorithm=algo) == expected
    all_p, live_p, removed_p = load_properties_v159()
    assert len(all_p) == 144 and len(live_p) == 79 and len(removed_p) == 65
    assert len(ALL_55_ERROR_CODES) == 55


@pytest.mark.selftest
def test_selftest_08_mmdb_builder_binary_tree_and_metadata_verification(tmp_path: Path) -> None:
    """Verify pure-Python synthetic MMDB v2 binary search tree, separator, metadata, and lookups."""
    mmdb_path = build_synthetic_geoip_mmdb(
        tmp_path / "geoip.mmdb",
        entries=[
            GeoIpCityEntry("198.51.100.42/32", "GB", "United Kingdom", "London", "Europe/London", 51.5074, -0.1278),
            GeoIpCityEntry("198.51.100.4/32", "US", "United States", "New York", "America/New_York", 40.7128, -74.0060),
            GeoIpCityEntry("203.0.113.42/32", "DE", "Germany", "Berlin", "Europe/Berlin", 52.5200, 13.4050),
        ],
    )
    raw = mmdb_path.read_bytes()
    assert MMDB_METADATA_MARKER in raw

    meta, rec_gb = parse_and_lookup_mmdb(mmdb_path, "198.51.100.42")
    assert meta["binary_format_major_version"] == 2
    assert meta["binary_format_minor_version"] == 0
    assert meta["record_size"] == 24
    assert meta["ip_version"] == 6
    assert meta["database_type"] == "GeoIP2-City"
    assert rec_gb is not None
    assert rec_gb["country"]["iso_code"] == "GB"
    assert rec_gb["city"]["names"]["en"] == "London"
    assert rec_gb["location"]["time_zone"] == "Europe/London"
    assert abs(rec_gb["location"]["latitude"] - 51.5074) < 1e-4

    _, rec_us = parse_and_lookup_mmdb(mmdb_path, "198.51.100.4")
    assert rec_us is not None and rec_us["country"]["iso_code"] == "US" and rec_us["location"]["time_zone"] == "America/New_York"

    _, rec_miss = parse_and_lookup_mmdb(mmdb_path, "192.0.2.99")
    assert rec_miss is None

    # DEFECT-4 proof: overlapping /24 + /32 preserves BOTH sibling and specific override regardless of input order
    us_24 = GeoIpCityEntry("198.51.100.0/24", "US", "United States", "New York", "America/New_York", 40.7128, -74.0060)
    gb_32 = GeoIpCityEntry("198.51.100.42/32", "GB", "United Kingdom", "London", "Europe/London", 51.5074, -0.1278)
    for name, ordered in (("overlap_fwd.mmdb", [us_24, gb_32]), ("overlap_rev.mmdb", [gb_32, us_24])):
        p_ov = build_synthetic_geoip_mmdb(tmp_path / name, entries=ordered)
        _, r_spec = parse_and_lookup_mmdb(p_ov, "198.51.100.42")
        _, r_adj = parse_and_lookup_mmdb(p_ov, "198.51.100.43")
        _, r_sib = parse_and_lookup_mmdb(p_ov, "198.51.100.99")
        _, r_out = parse_and_lookup_mmdb(p_ov, "192.0.2.1")
        assert r_spec is not None and r_spec["country"]["iso_code"] == "GB"
        assert r_adj is not None and r_adj["country"]["iso_code"] == "US"
        assert r_sib is not None and r_sib["country"]["iso_code"] == "US"
        assert r_out is None

    # ::/0 catch-all works standalone and alongside specific IPv4 overrides without IndexError
    de_all = GeoIpCityEntry("::/0", "DE", "Germany", "Berlin", "Europe/Berlin", 52.5200, 13.4050)
    p_all = build_synthetic_geoip_mmdb(tmp_path / "all_v6.mmdb", entries=[de_all])
    _, r_v4 = parse_and_lookup_mmdb(p_all, "198.51.100.42")
    _, r_v6 = parse_and_lookup_mmdb(p_all, "2001:db8::1")
    assert r_v4 is not None and r_v4["country"]["iso_code"] == "DE"
    assert r_v6 is not None and r_v6["country"]["iso_code"] == "DE"

    p_mix = build_synthetic_geoip_mmdb(tmp_path / "all_v6_override.mmdb", entries=[gb_32, de_all])
    assert parse_and_lookup_mmdb(p_mix, "198.51.100.42")[1]["country"]["iso_code"] == "GB"
    assert parse_and_lookup_mmdb(p_mix, "198.51.100.99")[1]["country"]["iso_code"] == "DE"
    assert parse_and_lookup_mmdb(p_mix, "fe80::1")[1]["country"]["iso_code"] == "DE"


@pytest.mark.selftest
def test_selftest_09_cli_client_fail_loud_and_stub_protocol(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify missing cfm-cli raises AssertionError (never skips) and CfmCliClient/CfmCliSession protocol."""
    missing = tmp_path / "does_not_exist_cfm_cli"
    with pytest.raises(AssertionError, match="cfm-cli binary not found"):
        resolve_cfm_cli_bin(missing)

    # L3 proof: inherited CFM_* env vars are stripped while explicit extra_env overlays survive
    monkeypatch.setenv("CFM_STRAY_HOST_VAR", "must_not_leak")
    clean_env = build_clean_env(extra_env={"CFM_GITHUB_API_BASE": "http://127.0.0.1:9999"})
    assert "CFM_STRAY_HOST_VAR" not in clean_env
    assert clean_env["CFM_GITHUB_API_BASE"] == "http://127.0.0.1:9999"

    # L4 proof: JSON boolean `true` cannot alias integer `expected_id=1`
    with pytest.raises(AssertionError, match="session id mismatch"):
        _validate_envelope(
            {"id": True, "ok": True, "data": {}},
            cmd="ping",
            raw_stdout='{"id":true,"ok":true,"data":{}}',
            stderr="",
            exit_code=None,
            expected_id=1,
        )

    # Create an ephemeral stub cfm-cli implementing exact exec + session protocol
    stub = tmp_path / "stub_cfm_cli.py"
    stub.write_text(
        """#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
i = 0
while i < len(args) and args[i].startswith("--"):
    i += 2
mode = args[i]
if mode == "exec":
    cmd = args[i + 1]
    if cmd == "ok_cmd":
        print(json.dumps({"ok": True, "data": {"pong": True}}))
        sys.exit(0)
    print(json.dumps({"ok": False, "error": {"code": "ProfileNotFound", "params": {"profile_id": "x"}}}))
    sys.exit(1)
elif mode == "session":
    events = [{"event": "onigiri://vault-status-changed", "payload": {"unlocked": True}}]
    for line in sys.stdin:
        if not line.strip():
            continue
        req = json.loads(line)
        rid, cmd = req["id"], req["cmd"]
        if cmd == "poll_events":
            out = list(events)
            events.clear()
            print(json.dumps({"id": rid, "ok": True, "data": out}), flush=True)
        elif cmd == "fail_cmd":
            print(json.dumps({"id": rid, "ok": False, "error": {"code": "VaultLocked", "params": {}}}), flush=True)
        else:
            print(json.dumps({"id": rid, "ok": True, "data": {"echo": cmd, "args": req.get("args", {})}}), flush=True)
""",
        encoding="utf-8",
    )
    os.chmod(stub, stat.S_IRWXU)

    client = CfmCliClient(stub, data_dir=tmp_path / "d")
    assert client.exec("ok_cmd") == {"pong": True}
    err = client.exec_expect_error("bad_cmd", "ProfileNotFound", expected_param_keys=("profile_id",))
    assert err.params["profile_id"] == "x"

    with client.session() as sess:
        assert sess.call("ping_test", {"a": 1}) == {"echo": "ping_test", "args": {"a": 1}}
        sess.call_expect_error("fail_cmd", "VaultLocked")
        ev = sess.wait_for_event("onigiri://vault-status-changed", lambda p: p.get("unlocked") is True, timeout=3.0)
        assert ev["payload"]["unlocked"] is True


@pytest.mark.selftest
def test_selftest_10_playwright_chromium_tauri_bridge_and_phone_home_guard() -> None:
    """Verify Playwright Chromium (1280x900, DISPLAY=:99), Tauri bridge plain-AppError reject, and phone-home guard."""
    html = """<!doctype html>
<html>
<head><title>Bridge SelfTest</title></head>
<body>
  <h1 id="title" style="color: rgb(17, 18, 20); font-variant-numeric: tabular-nums;">123456</h1>
  <div id="event-log"></div>
  <script>
    window.runBridgeCheck = async () => {
      const ok = await window.__TAURI_INTERNALS__.invoke("get_profile_detail", { profileId: "abc" });
      const created = await window.__TAURI_INTERNALS__.invoke("create_profile", { req: { name: "UiCreated", notes: "bridge" } });
      let rejectedPlain = null;
      let wasErrorInstance = null;
      try {
        await window.__TAURI_INTERNALS__.invoke("trigger_error", {});
      } catch (e) {
        wasErrorInstance = (e instanceof Error);
        rejectedPlain = e;
      }
      await window.__TAURI_INTERNALS__.invoke("plugin:clipboard-manager|write_text", { text: "654321" });
      const cbId = window.__TAURI_INTERNALS__.transformCallback((ev) => {
        document.getElementById("event-log").textContent = ev.event + ":" + ev.payload.status;
      });
      await window.__TAURI_INTERNALS__.invoke("plugin:event|listen", { event: "onigiri://profile-status-changed", handler: cbId });
      return { isTauri: window.isTauri, ok, created, wasErrorInstance, rejectedPlain };
    };
  </script>
</body>
</html>"""

    def mock_ipc(cmd: str, args: dict) -> dict:
        if cmd == "get_profile_detail":
            # Verify top-level camelCase -> snake_case normalization!
            assert "profile_id" in args and args["profile_id"] == "abc"
            return {"ok": True, "data": {"id": "abc", "name": "Test"}}
        if cmd == "create_profile":
            # Verify single-req Tauri command unwrapped cleanly to flat cfm-cli dict
            assert "req" not in args and args == {"name": "UiCreated", "notes": "bridge"}
            return {"ok": True, "data": {"id": "p-ui-1", "name": args["name"]}}
        if cmd == "trigger_error":
            return {"ok": False, "error": {"code": "InvalidMasterPassword", "params": {}}}
        return {"ok": True, "data": None}

    with HttpEchoServer(default_html=html) as srv:
        with UiSession(headed=False) as ui:
            ui.attach_mock_ipc(mock_ipc)
            ui.goto(f"{srv.base_url}/html")
            assert ui.page.title() == "Bridge SelfTest"
            assert ui.computed_style("#title", "color") == "rgb(17, 18, 20)"
            assert "tabular-nums" in ui.computed_style("#title", "font-variant-numeric")

            res = ui.page.evaluate("() => window.runBridgeCheck()")
            assert res["isTauri"] is True
            assert res["ok"] == {"id": "abc", "name": "Test"}
            assert res["created"] == {"id": "p-ui-1", "name": "UiCreated"}
            # CRITICAL tauri-specta@2.0.0-rc.29 invariant: rejected error MUST NOT be `instanceof Error`!
            assert res["wasErrorInstance"] is False
            assert res["rejectedPlain"] == {"code": "InvalidMasterPassword", "params": {}}
            assert ui.clipboard_writes == ["654321"]

            dispatched = ui.emit_window_event("onigiri://profile-status-changed", {"status": "Running"})
            assert dispatched == 1
            assert ui.page.locator("#event-log").text_content() == "onigiri://profile-status-changed:Running"
            ui.assert_clean()

            # Prove phone-home detector catches external requests
            ui.page.evaluate("() => fetch('https://telemetry.example.invalid/ping').catch(() => {})")
            with pytest.raises(AssertionError, match="ZERO-TELEMETRY VIOLATION"):
                ui.assert_no_external_requests()


if __name__ == "__main__":
    raise SystemExit(
        int(
            pytest.main(
                ["-c", str(E2E_ROOT / "pytest.ini"), "-o", "python_files=selftest_*.py", "-m", "selftest", str(__file__), "-v"]
            )
        )
    )

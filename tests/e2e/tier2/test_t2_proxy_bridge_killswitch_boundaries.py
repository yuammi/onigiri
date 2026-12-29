"""Tier 2 Module 2.4: Proxy Library, GeoIP Faults, Strict Proxy Mode & Loopback Kill-Switch Boundaries.

Tests T2-069 through T2-090 (22 tests).
"""

from __future__ import annotations

import socket
import urllib.parse
from pathlib import Path

import pytest

from harness.cli_client import CfmCliClient
from harness.fs_sqlite import query_manager_db
from harness.mmdb_builder import build_synthetic_geoip_mmdb
from harness.scenarios import (
    assert_proxy_probe_rejected_promptly,
    assert_socket_cut_promptly,
    extract_bridge_port,
    launch_and_capture,
    probe_connect_through_proxy,
    probe_http_through_proxy,
    probe_socks5_through_proxy,
    seed_active_kernel,
    seed_proxy,
)
from mocks._net import unused_local_port
from mocks.echo_server import HttpEchoServer, TcpEchoServer
from mocks.geoip_server import GeoIpRouteConfig, MockGeoIpServer, US_NEW_YORK
from mocks.http_proxy import MockHttpProxy
from mocks.socks5_proxy import MockSocks5Proxy

pytestmark = pytest.mark.tier2


def test_proxy_upsert_invalid_port_zero_or_empty_host_validation_failed(cfm_session) -> None:
    """T2-069 (F020, ValidationFailed): port=0, empty host, and host with spaces fail with ValidationFailed."""
    for bad in (
        {"name": "P0", "protocol": "http", "host": "127.0.0.1", "port": 0},
        {"name": "PE", "protocol": "http", "host": "", "port": 8080},
        {"name": "PS", "protocol": "http", "host": "bad host", "port": 8080},
    ):
        cfm_session.call_expect_error("upsert_proxy", "VALIDATION_FAILED", bad, expected_param_keys=("field", "reason"))


def test_proxy_batch_import_malformed_lines_reported_without_aborting_valid(cfm_session) -> None:
    """T2-070 (F020, InvalidProxyFormat): Batch import persists valid lines while reporting per-line InvalidProxyFormat errors."""
    raw = "\n".join(
        [
            "http://u1:p1@127.0.0.1:9201",
            "ftp://user:pass@127.0.0.1:21",
            "not-a-proxy-at-all",
            "127.0.0.1:99999",
            "http://:8080",
            "socks5://u2:p2@127.0.0.1:9202",
        ]
    )
    res = cfm_session.call("batch_import_proxies", {"raw_text": raw})
    assert len(res["imported"]) == 2
    assert len(res["errors"]) == 4
    for err in res["errors"]:
        assert err["error"]["code"] == "INVALID_PROXY_FORMAT"
    assert len(cfm_session.call("list_proxies")) == 2


def test_proxy_batch_import_only_comments_and_blanks(cfm_session) -> None:
    """T2-071 (F020): Batch containing only comments and blank lines returns imported=0, duplicates=0, errors=[]."""
    res = cfm_session.call("batch_import_proxies", {"raw_text": "# comment 1\n\n   # comment 2\n   \n"})
    assert res["imported"] == [] and res["duplicates"] == 0 and res["errors"] == []


def test_proxy_not_found_on_check_delete_usage_assign(cfm_session) -> None:
    """T2-072 (F020, F022, ProxyNotFound): Nonexistent proxy UUID returns ProxyNotFound across check, delete, usage, assign."""
    missing = "00000000-0000-4000-8000-000000000272"
    prof = cfm_session.call("create_profile", {"name": "BadPxAssign"})["profile"]
    for cmd, args in (
        ("check_proxy", {"id": missing}),
        ("delete_proxy", {"id": missing}),
        ("get_proxy_usage", {"id": missing}),
        ("assign_profile_proxy", {"profile_id": prof["id"], "proxy_id": missing}),
    ):
        err = cfm_session.call_expect_error(cmd, "PROXY_NOT_FOUND", args, expected_param_keys=("proxy_id",))
        assert err.params["proxy_id"] == missing


def test_proxy_check_unreachable_port_returns_proxy_unreachable(cfm_session) -> None:
    """T2-073 (F021, ProxyUnreachable): Checking a closed loopback port returns ProxyUnreachable(host, port) & marks Error."""
    dead_port = unused_local_port()
    px = seed_proxy(cfm_session, name="DeadPort", protocol="http", host="127.0.0.1", port=dead_port)
    err = cfm_session.call_expect_error("check_proxy", "PROXY_UNREACHABLE", {"id": px["id"]}, expected_param_keys=("host", "port"))
    assert err.params["host"] == "127.0.0.1" and err.params["port"] == str(dead_port)
    saved = next(p for p in cfm_session.call("list_proxies") if p["id"] == px["id"])
    assert str(saved["health_status"]).lower() == "error"


def test_proxy_check_http_407_returns_proxy_auth_failed(
    cfm_cli: CfmCliClient, mock_geoip: MockGeoIpServer
) -> None:
    """T2-074 (F021, ProxyAuthFailed): HTTP 407 rejection returns ProxyAuthFailed(host, port) and sets DB health Error."""
    with MockHttpProxy(username="good", password="good") as px_srv:
        with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
            px = seed_proxy(sess, name="Bad407", protocol="http", host=px_srv.host, port=px_srv.port, username="good", password="wrong")
            sess.call_expect_error("check_proxy", "PROXY_AUTH_FAILED", {"id": px["id"]}, expected_param_keys=("host", "port"))
            saved = next(p for p in sess.call("list_proxies") if p["id"] == px["id"])
            assert str(saved["health_status"]).lower() == "error"


def test_proxy_check_socks5_auth_reject_returns_proxy_auth_failed(
    cfm_cli: CfmCliClient, mock_geoip: MockGeoIpServer
) -> None:
    """T2-075 (F021, ProxyAuthFailed): SOCKS5 RFC 1929 auth failure returns ProxyAuthFailed(host, port)."""
    with MockSocks5Proxy(username="s_good", password="s_good") as s5:
        with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
            px = seed_proxy(sess, name="BadS5", protocol="socks5", host=s5.host, port=s5.port, username="s_good", password="wrong")
            sess.call_expect_error("check_proxy", "PROXY_AUTH_FAILED", {"id": px["id"]}, expected_param_keys=("host", "port"))


def test_proxy_check_geoip_all_endpoints_down_returns_geoip_failed(
    cfm_cli: CfmCliClient, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer
) -> None:
    """T2-076 (F021, GeoIpLookupFailed): When all CFM_GEOIP_ENDPOINTS return 500/invalid JSON and no .mmdb, returns GeoIpLookupFailed."""
    u1 = mock_geoip.add_route("/err1", GeoIpRouteConfig(mode="status", status_code=500))
    u2 = mock_geoip.add_route("/err2", GeoIpRouteConfig(mode="invalid_json"))
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": f"{u1},{u2}"}) as sess:
        px = seed_proxy(sess, name="GeoDown", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password)
        sess.call_expect_error("check_proxy", "GEO_IP_LOOKUP_FAILED", {"id": px["id"]}, expected_param_keys=("reason",))


def test_proxy_check_geoip_multi_endpoint_fallback_succeeds_on_second(
    cfm_cli: CfmCliClient, mock_geoip: MockGeoIpServer
) -> None:
    """T2-077 (F021, E22): Primary GeoIP 500 fails over transparently to secondary proxy-only endpoint strictly via proxy."""
    mock_geoip.add_route("/p1", GeoIpRouteConfig(mode="status", status_code=500))
    mock_geoip.add_route("/p2", US_NEW_YORK)
    u1 = mock_geoip.proxy_only_url("/p1", synthetic_host="geo1.camoufox.test")
    u2 = mock_geoip.proxy_only_url("/p2", synthetic_host="geo2.camoufox.test")
    with MockHttpProxy(
        username="u",
        password="p",
        domain_map={"geo1.camoufox.test": "127.0.0.1", "geo2.camoufox.test": "127.0.0.1"},
    ) as proxy:
        with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": f"{u1},{u2}"}) as sess:
            px = seed_proxy(sess, name="FallbackGeo", protocol="http", host=proxy.host, port=proxy.port, username="u", password="p")
            rep = sess.call("check_proxy", {"id": px["id"]})
            assert str(rep["health_status"]).lower() == "ok"
            assert rep["timezone"] == "America/New_York"
            assert proxy.request_count >= 2


def test_geoip_import_corrupt_mmdb_file_rejected(cfm_session, isolated_data_root: Path, tmp_path: Path) -> None:
    """T2-078 (F021): Corrupt non-MMDB file is rejected cleanly without disturbing an existing valid geoip.mmdb."""
    valid_src = build_synthetic_geoip_mmdb(tmp_path / "valid.mmdb")
    cfm_session.call("import_geoip_mmdb", {"src_path": str(valid_src)})
    valid_bytes = (isolated_data_root / "geoip" / "geoip.mmdb").read_bytes()

    corrupt = tmp_path / "corrupt.mmdb"
    corrupt.write_text("NOT A MAXMIND DATABASE", encoding="utf-8")
    resp = cfm_session.call_raw("import_geoip_mmdb", {"src_path": str(corrupt)})
    assert resp.ok is False and resp.error is not None
    assert (isolated_data_root / "geoip" / "geoip.mmdb").read_bytes() == valid_bytes


def test_strict_proxy_mode_global_blocks_unproxied_launch(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-079 (F031, E12, ProxyRequiredInStrictMode): Global strict_proxy_mode=true blocks proxy_id=null and frees lease."""
    seed_active_kernel(cfm_session, tmp_path)
    cfm_session.call("update_settings", {"patch": {"strict_proxy_mode": True}})
    prof = cfm_session.call("create_profile", {"name": "StrictGlobal"})["profile"]
    cfm_session.call_expect_error(
        "launch_profile",
        "PROXY_REQUIRED_IN_STRICT_MODE",
        {"id": prof["id"], "opts": {"force_ignore_warnings": False}},
        expected_param_keys=("profile_id",),
    )
    assert query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT COUNT(*) FROM profile_leases")[0][0] == 0


def test_strict_proxy_mode_per_profile_override_blocks_even_when_global_off(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-080 (F031, E12, ProxyRequiredInStrictMode): Per-profile strict_proxy=true blocks even with global off."""
    seed_active_kernel(cfm_session, tmp_path)
    cfm_session.call("update_settings", {"patch": {"strict_proxy_mode": False}})
    prof = cfm_session.call(
        "create_profile",
        {"name": "StrictPerProf", "network_policy": {"auto_proxy_align": True, "strict_proxy": True, "webrtc_ipv4_only": True}},
    )["profile"]
    cfm_session.call_expect_error(
        "launch_profile",
        "PROXY_REQUIRED_IN_STRICT_MODE",
        {"id": prof["id"], "opts": {"force_ignore_warnings": False}},
        expected_param_keys=("profile_id",),
    )
    assert query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT COUNT(*) FROM profile_leases")[0][0] == 0


def test_launch_preflight_blocks_unreachable_proxy_and_releases_lease(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-081 (F031, ProxyUnreachable): Unreachable proxy intercepts launch and cleanly releases lease & profile.lock."""
    seed_active_kernel(cfm_session, tmp_path)
    dead_port = unused_local_port()
    px = seed_proxy(cfm_session, name="DeadLaunch", protocol="http", host="127.0.0.1", port=dead_port)
    prof = cfm_session.call("create_profile", {"name": "UnreachLaunch", "proxy_id": px["id"]})["profile"]
    cfm_session.call_expect_error(
        "launch_profile",
        "PROXY_UNREACHABLE",
        {"id": prof["id"], "opts": {"force_ignore_warnings": False}},
        expected_param_keys=("host", "port"),
    )
    assert query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT COUNT(*) FROM profile_leases")[0][0] == 0


def test_launch_preflight_blocks_auth_failed_proxy_and_releases_lease(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T2-082 (F031, ProxyAuthFailed): 407 proxy intercepts launch with ProxyAuthFailed and releases lease."""
    with MockHttpProxy(username="real", password="real") as px_srv:
        with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
            seed_active_kernel(sess, tmp_path)
            px = seed_proxy(sess, name="AuthFailLaunch", protocol="http", host=px_srv.host, port=px_srv.port, username="real", password="wrong")
            prof = sess.call("create_profile", {"name": "AuthFailProf", "proxy_id": px["id"]})["profile"]
            sess.call_expect_error(
                "launch_profile",
                "PROXY_AUTH_FAILED",
                {"id": prof["id"], "opts": {"force_ignore_warnings": False}},
                expected_param_keys=("host", "port"),
            )
            assert query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT COUNT(*) FROM profile_leases")[0][0] == 0


def test_killswitch_http_upstream_drops_mid_session_never_direct_fallback(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_echo: HttpEchoServer, mock_tcp_echo: TcpEchoServer, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T2-083 (F023, E09): Killing HTTP upstream mid-session hard-fails new HTTP & CONNECT requests with ZERO direct fallback."""
    upstream = MockHttpProxy(username="ku", password="kp")
    upstream.start()
    try:
        with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
            seed_active_kernel(sess, tmp_path)
            px = seed_proxy(sess, name="KsHttp", protocol="http", host=upstream.host, port=upstream.port, username="ku", password="kp", check=True)
            prof = sess.call("create_profile", {"name": "KsHttpProf", "proxy_id": px["id"]})["profile"]
            cap = launch_and_capture(sess, isolated_data_root, prof["id"])
            try:
                port = extract_bridge_port(cap, isolated_data_root / "db" / "manager.db", prof["id"])
                st1, _ = probe_http_through_proxy("127.0.0.1", port, f"{mock_echo.base_url}/before")
                assert st1 == 200
                hits_before = len(mock_echo.requests)
                tcp_before = mock_tcp_echo.connections_accepted

                # KILL UPSTREAM while echo targets remain live on 127.0.0.1!
                upstream.set_unreachable()

                assert_proxy_probe_rejected_promptly(
                    lambda: probe_http_through_proxy("127.0.0.1", port, f"{mock_echo.base_url}/after"),
                    forbidden_codes=(200,),
                    context="T2-083 HTTP after upstream kill",
                )
                assert_proxy_probe_rejected_promptly(
                    lambda: probe_connect_through_proxy("127.0.0.1", port, "127.0.0.1", mock_tcp_echo.port),
                    forbidden_codes=(200,),
                    context="T2-083 CONNECT after upstream kill",
                )

                assert len(mock_echo.requests) == hits_before, "KILL-SWITCH LEAK: direct HTTP hit occurred!"
                assert mock_tcp_echo.connections_accepted == tcp_before, "KILL-SWITCH LEAK: direct TCP hit occurred!"
            finally:
                sess.call("stop_profile", {"id": prof["id"]})
    finally:
        upstream.stop()


def test_killswitch_http_upstream_drops_mid_tunnel_cuts_active_stream(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_tcp_echo: TcpEchoServer, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T2-084 (F023, E09): Force-closing upstream socket mid-tunnel cuts active bridge stream immediately without reconnect."""
    with MockHttpProxy(username="kt", password="kp") as upstream:
        with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
            seed_active_kernel(sess, tmp_path)
            px = seed_proxy(sess, name="KsMid", protocol="http", host=upstream.host, port=upstream.port, username="kt", password="kp", check=True)
            prof = sess.call("create_profile", {"name": "KsMidProf", "proxy_id": px["id"]})["profile"]
            cap = launch_and_capture(sess, isolated_data_root, prof["id"])
            try:
                port = extract_bridge_port(cap, isolated_data_root / "db" / "manager.db", prof["id"])
                sock = socket.create_connection(("127.0.0.1", port), timeout=5)
                sock.settimeout(5)
                try:
                    sock.sendall(f"CONNECT 127.0.0.1:{mock_tcp_echo.port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode())
                    assert b"200" in sock.recv(1024)
                    sock.sendall(b"PING open\n")
                    assert sock.recv(1024) == b"PONG open\n"

                    assert upstream.drop_active_tunnels(rst=True) >= 1
                    assert_socket_cut_promptly(
                        sock,
                        timeout=3.0,
                        context="T2-084 active HTTP CONNECT tunnel after upstream RST",
                    )
                finally:
                    sock.close()
            finally:
                sess.call("stop_profile", {"id": prof["id"]})


def test_killswitch_socks5_upstream_drops_never_direct_fallback(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_tcp_echo: TcpEchoServer, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T2-085 (F023, E09): Killing SOCKS5 upstream hard-fails subsequent bridge requests with zero direct target hits."""
    upstream = MockSocks5Proxy(username="ks5", password="kp5")
    upstream.start()
    try:
        with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
            seed_active_kernel(sess, tmp_path)
            px = seed_proxy(sess, name="KsS5", protocol="socks5", host=upstream.host, port=upstream.port, username="ks5", password="kp5", check=True)
            prof = sess.call("create_profile", {"name": "KsS5Prof", "proxy_id": px["id"]})["profile"]
            cap = launch_and_capture(sess, isolated_data_root, prof["id"])
            try:
                port = extract_bridge_port(cap, isolated_data_root / "db" / "manager.db", prof["id"])
                st1, r1 = probe_connect_through_proxy("127.0.0.1", port, "127.0.0.1", mock_tcp_echo.port, b"PING ok\n")
                assert st1 == 200 and r1 == b"PONG ok\n"
                hits_before = mock_tcp_echo.connections_accepted

                upstream.set_unreachable()
                assert_proxy_probe_rejected_promptly(
                    lambda: probe_connect_through_proxy("127.0.0.1", port, "127.0.0.1", mock_tcp_echo.port),
                    forbidden_codes=(200,),
                    context="T2-085 CONNECT after SOCKS5 upstream kill",
                )
                assert mock_tcp_echo.connections_accepted == hits_before
            finally:
                sess.call("stop_profile", {"id": prof["id"]})
    finally:
        upstream.stop()


def test_killswitch_upstream_auth_revoked_mid_session_hard_fails(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_echo: HttpEchoServer, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T2-086 (F023, E09): Flipping HTTP upstream to 407 mid-session hard-fails without leaking 407 auth prompt or direct hit."""
    with MockHttpProxy(username="au", password="ap") as upstream:
        with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
            seed_active_kernel(sess, tmp_path)
            px = seed_proxy(sess, name="AuthRev", protocol="http", host=upstream.host, port=upstream.port, username="au", password="ap", check=True)
            prof = sess.call("create_profile", {"name": "AuthRevProf", "proxy_id": px["id"]})["profile"]
            cap = launch_and_capture(sess, isolated_data_root, prof["id"])
            try:
                port = extract_bridge_port(cap, isolated_data_root / "db" / "manager.db", prof["id"])
                st1, _ = probe_http_through_proxy("127.0.0.1", port, f"{mock_echo.base_url}/ok")
                assert st1 == 200
                hits = len(mock_echo.requests)

                upstream.reject_new("407")
                assert_proxy_probe_rejected_promptly(
                    lambda: probe_http_through_proxy("127.0.0.1", port, f"{mock_echo.base_url}/revoked"),
                    forbidden_codes=(200, 407),
                    context="T2-086 HTTP after upstream 407 revocation",
                )
                assert len(mock_echo.requests) == hits
            finally:
                sess.call("stop_profile", {"id": prof["id"]})


def test_killswitch_socks5_auth_revoked_mid_session_hard_fails(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_tcp_echo: TcpEchoServer, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T2-087 (F023, E09): Revoking SOCKS5 RFC 1929 auth mid-session hard-fails without direct fallback."""
    with MockSocks5Proxy(username="sau", password="sap") as upstream:
        with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
            seed_active_kernel(sess, tmp_path)
            px = seed_proxy(sess, name="S5Rev", protocol="socks5", host=upstream.host, port=upstream.port, username="sau", password="sap", check=True)
            prof = sess.call("create_profile", {"name": "S5RevProf", "proxy_id": px["id"]})["profile"]
            cap = launch_and_capture(sess, isolated_data_root, prof["id"])
            try:
                port = extract_bridge_port(cap, isolated_data_root / "db" / "manager.db", prof["id"])
                rep1, r1 = probe_socks5_through_proxy("127.0.0.1", port, "127.0.0.1", mock_tcp_echo.port, b"PING s\n")
                assert rep1 == 0 and r1 == b"PONG s\n"
                hits = mock_tcp_echo.connections_accepted

                upstream.set_auth_failure(True)
                assert_proxy_probe_rejected_promptly(
                    lambda: probe_socks5_through_proxy("127.0.0.1", port, "127.0.0.1", mock_tcp_echo.port),
                    forbidden_codes=(0,),
                    context="T2-087 SOCKS5 after RFC1929 auth revocation",
                )
                assert mock_tcp_echo.connections_accepted == hits
            finally:
                sess.call("stop_profile", {"id": prof["id"]})


def test_killswitch_stop_profile_immediately_cuts_active_bridge_tunnel(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_tcp_echo: TcpEchoServer, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T2-088 (F023, E09): stop_profile fires CancellationToken cutting live open tunnel immediately."""
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
        seed_active_kernel(sess, tmp_path)
        px = seed_proxy(sess, name="CancelPx", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        prof = sess.call("create_profile", {"name": "CancelTunnel", "proxy_id": px["id"]})["profile"]
        cap = launch_and_capture(sess, isolated_data_root, prof["id"])
        port = extract_bridge_port(cap, isolated_data_root / "db" / "manager.db", prof["id"])
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        sock.settimeout(5)
        try:
            sock.sendall(f"CONNECT 127.0.0.1:{mock_tcp_echo.port} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode())
            assert b"200" in sock.recv(1024)
            sock.sendall(b"PING live\n")
            assert sock.recv(1024) == b"PONG live\n"

            sess.call("stop_profile", {"id": prof["id"]})
            assert_socket_cut_promptly(
                sock,
                timeout=3.0,
                context="T2-088 active bridge tunnel after stop_profile",
            )
        finally:
            sock.close()


def test_bridge_upstream_blackhole_timeout_does_not_leak_direct(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_echo: HttpEchoServer, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T2-089 (F023, E09): Hanging blackhole upstream never causes bridge to fall back directly to target host."""
    with MockHttpProxy(username="bh", password="bh") as upstream:
        with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
            seed_active_kernel(sess, tmp_path)
            px = seed_proxy(sess, name="BhPx", protocol="http", host=upstream.host, port=upstream.port, username="bh", password="bh", check=True)
            prof = sess.call("create_profile", {"name": "BhProf", "proxy_id": px["id"]})["profile"]
            cap = launch_and_capture(sess, isolated_data_root, prof["id"])
            try:
                port = extract_bridge_port(cap, isolated_data_root / "db" / "manager.db", prof["id"])
                hits_before = len(mock_echo.requests)
                upstream.reject_new("hang")
                # Intentional blackhole upstream ("hang"): TimeoutError is valid; zero direct-hit check below enforces Kill-Switch.
                try:
                    st, _ = probe_http_through_proxy("127.0.0.1", port, f"{mock_echo.base_url}/hang", timeout=2.0)
                    assert st != 200
                except (TimeoutError, ConnectionResetError, BrokenPipeError, EOFError, OSError):
                    pass
                assert len(mock_echo.requests) == hits_before
            finally:
                sess.call("stop_profile", {"id": prof["id"]})


def test_proxy_password_special_chars_url_encoded_and_unicode(
    cfm_cli: CfmCliClient, mock_geoip: MockGeoIpServer
) -> None:
    """T2-090 (F020, F023): Passwords containing @:/%#? and UTF-8 work via both upsert_proxy and URL-encoded batch import."""
    special_pw = "p@ss:w/rd#中"
    with MockHttpProxy(username="spec_u", password=special_pw) as upstream:
        with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
            p1 = seed_proxy(sess, name="SpecUpsert", protocol="http", host=upstream.host, port=upstream.port, username="spec_u", password=special_pw)
            rep1 = sess.call("check_proxy", {"id": p1["id"]})
            assert str(rep1["health_status"]).lower() == "ok"
            assert ("spec_u", special_pw) in upstream.saw_credentials

            # Also verify URL-encoded batch import on a second proxy instance
            with MockHttpProxy(username="spec_u", password=special_pw) as upstream2:
                enc_pw = urllib.parse.quote(special_pw, safe="")
                res = sess.call("batch_import_proxies", {"raw_text": f"http://spec_u:{enc_pw}@{upstream2.host}:{upstream2.port}"})
                assert len(res["imported"]) == 1
                p2 = next(p for p in sess.call("list_proxies") if p["port"] == upstream2.port)
                rep2 = sess.call("check_proxy", {"id": p2["id"]})
                assert str(rep2["health_status"]).lower() == "ok"
                assert ("spec_u", special_pw) in upstream2.saw_credentials

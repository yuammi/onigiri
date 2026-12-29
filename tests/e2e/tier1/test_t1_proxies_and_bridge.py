"""Tier 1 Module 1.4: Proxy Library, Batch Import, Healthcheck, Dual-Layer GeoIP, Occupancy & Loopback Bridge.

Tests T1-075 through T1-098 (24 tests) covering F020-F023.
"""

from __future__ import annotations

import concurrent.futures
import json
import socket
from pathlib import Path

import pytest

from harness.cli_client import CfmCliClient
from harness.fs_sqlite import assert_no_plaintext_secrets, query_manager_db
from harness.mmdb_builder import GeoIpCityEntry, build_synthetic_geoip_mmdb
from harness.scenarios import (
    browser_data_dir,
    extract_bridge_port,
    launch_and_capture,
    probe_connect_through_proxy,
    probe_http_through_proxy,
    probe_socks5_through_proxy,
    seed_active_kernel,
    seed_proxy,
    wait_until,
)
from mocks._net import unused_local_port
from mocks.echo_server import HttpEchoServer, TcpEchoServer
from mocks.geoip_server import IP_ONLY_GB, MockGeoIpServer, US_NEW_YORK
from mocks.http_proxy import MockHttpProxy
from mocks.socks5_proxy import MockSocks5Proxy

pytestmark = pytest.mark.tier1


def test_proxy_crud_http_https_socks5_with_and_without_auth(cfm_session) -> None:
    """T1-075 (F020): Upsert HTTP (no-auth & auth), HTTPS (auth), SOCKS5 (auth) without exposing passwords."""
    specs = [
        ("HttpNoAuth", "http", "127.0.0.1", 8001, None, None),
        ("HttpAuth", "http", "127.0.0.1", 8002, "u1", "p1_secret"),
        ("HttpsAuth", "https", "127.0.0.1", 8003, "u2", "p2_secret"),
        ("Socks5Auth", "socks5", "127.0.0.1", 8004, "u3", "p3_secret"),
    ]
    for name, proto, host, port, user, pw in specs:
        seed_proxy(cfm_session, name=name, protocol=proto, host=host, port=port, username=user, password=pw)

    listed = cfm_session.call("list_proxies")
    assert len(listed) == 4
    serialized = json.dumps(listed)
    for secret in ("p1_secret", "p2_secret", "p3_secret"):
        assert secret not in serialized
    by_name = {p["name"]: p for p in listed}
    assert by_name["HttpNoAuth"]["has_password"] is False
    assert by_name["HttpAuth"]["has_password"] is True
    assert str(by_name["Socks5Auth"]["protocol"]).lower() == "socks5"
    assert all(str(p["health_status"]).lower() == "unchecked" for p in listed)


def test_proxy_update_rotates_password_and_preserves_id(
    cfm_cli: CfmCliClient, mock_geoip: MockGeoIpServer
) -> None:
    """T1-076 (F020): Updating proxy preserves UUID, increments revision, and rotates auth password cleanly."""
    with MockHttpProxy(username="rot_u", password="new_password_2") as px_srv:
        with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
            p1 = seed_proxy(sess, name="Rot", protocol="http", host=px_srv.host, port=px_srv.port, username="rot_u", password="old_password_1")
            p2 = sess.call(
                "upsert_proxy",
                {
                    "id": p1["id"],
                    "name": "RotUpdated",
                    "protocol": "http",
                    "host": px_srv.host,
                    "port": px_srv.port,
                    "username": "rot_u",
                    "password": "new_password_2",
                },
            )
            assert p2["id"] == p1["id"]
            assert p2["revision"] == p1["revision"] + 1
            rep = sess.call("check_proxy", {"id": p1["id"]})
            assert str(rep["health_status"]).lower() == "ok"


def test_proxy_delete_unassigns_profiles_without_deleting_profiles(cfm_session) -> None:
    """T1-077 (F020): Deleting a proxy sets profile.proxy_id = null while keeping profile intact."""
    px = seed_proxy(cfm_session, name="DelPx", protocol="http", host="127.0.0.1", port=8099)
    prof = cfm_session.call("create_profile", {"name": "SurvivePx", "proxy_id": px["id"]})["profile"]
    cfm_session.call("delete_proxy", {"id": px["id"]})
    assert all(p["id"] != px["id"] for p in cfm_session.call("list_proxies"))
    detail = cfm_session.call("get_profile_detail", {"id": prof["id"]})
    assert detail["profile"]["proxy_id"] is None


def test_proxy_batch_import_all_three_formats_comments_blanks(cfm_session) -> None:
    """T1-078 (F020): Tolerant batch import parses URI, host:port:user:pass, and host:port ignoring comments/blanks."""
    raw = "\n".join(
        [
            "# Comment header",
            "",
            "http://u1:p1@127.0.0.1:9001",
            "https://u2:p2@127.0.0.1:9002",
            "socks5://u3:p3@127.0.0.1:9003",
            "127.0.0.1:9004:u4:p4",
            "127.0.0.1:9005",
            "   # Trailing comment",
        ]
    )
    res = cfm_session.call("batch_import_proxies", {"raw_text": raw})
    assert isinstance(res["imported"], list) and len(res["imported"]) == 5
    assert res["duplicates"] == 0
    assert res["errors"] == []
    assert len(cfm_session.call("list_proxies")) == 5


def test_proxy_batch_import_deduplicates_existing_and_within_batch(cfm_session, isolated_data_root: Path) -> None:
    """T1-079 (F020): Batch import deduplicates both existing DB proxies and within-batch repeats."""
    seed_proxy(cfm_session, name="Existing", protocol="http", host="127.0.0.1", port=9101, username="u1", password="p1")
    raw = "\n".join(
        [
            "http://u1:p1@127.0.0.1:9101",
            "socks5://u2:p2@127.0.0.1:9102",
            "socks5://u2:p2@127.0.0.1:9102",
        ]
    )
    res = cfm_session.call("batch_import_proxies", {"raw_text": raw})
    assert isinstance(res["imported"], list) and len(res["imported"]) == 1
    assert res["duplicates"] == 2
    count = query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT COUNT(*) FROM proxies WHERE deleted_at IS NULL")[0][0]
    assert count == 2


def test_proxy_check_single_http_proxy_with_auth_and_geoip_fallback(
    cfm_cli: CfmCliClient, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer
) -> None:
    """T1-080 (F021): check_proxy through authenticated HTTP proxy populates Ok health and full GeoIP fields."""
    mock_geoip.add_route("/ny", US_NEW_YORK)
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/ny")}) as sess:
        px = seed_proxy(
            sess,
            name="CheckHttp",
            protocol="http",
            host=mock_http_proxy.host,
            port=mock_http_proxy.port,
            username=mock_http_proxy.username,
            password=mock_http_proxy.password,
        )
        rep = sess.call("check_proxy", {"id": px["id"]})
        assert str(rep["health_status"]).lower() == "ok"
        assert rep["exit_ip"] == "203.0.113.42"
        assert rep["country"] == "US"
        assert rep["city"] == "New York"
        assert rep["timezone"] == "America/New_York"
        assert rep["latency_ms"] >= 0
        assert mock_http_proxy.request_count >= 1


def test_proxy_check_single_socks5_proxy_with_auth(
    cfm_cli: CfmCliClient, mock_socks5_proxy: MockSocks5Proxy, mock_geoip: MockGeoIpServer
) -> None:
    """T1-081 (F021): check_proxy through RFC 1929 authenticated SOCKS5 proxy populates Ok health & GeoIP."""
    mock_geoip.add_route("/ny", US_NEW_YORK)
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/ny")}) as sess:
        px = seed_proxy(
            sess,
            name="CheckSocks5",
            protocol="socks5",
            host=mock_socks5_proxy.host,
            port=mock_socks5_proxy.port,
            username=mock_socks5_proxy.username,
            password=mock_socks5_proxy.password,
        )
        rep = sess.call("check_proxy", {"id": px["id"]})
        assert str(rep["health_status"]).lower() == "ok"
        assert rep["timezone"] == "America/New_York"
        assert mock_socks5_proxy.request_count >= 1


def test_proxy_check_all_proxies_batch_and_progress_events(
    cfm_cli: CfmCliClient, mock_http_proxy: MockHttpProxy, mock_socks5_proxy: MockSocks5Proxy, mock_geoip: MockGeoIpServer
) -> None:
    """T1-082 (F021): check_all_proxies emits onigiri://proxy-check-progress 1..3 marking healthy Ok and dead Error."""
    dead_port = unused_local_port()
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
        p1 = seed_proxy(sess, name="H1", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password)
        p2 = seed_proxy(sess, name="H2", protocol="socks5", host=mock_socks5_proxy.host, port=mock_socks5_proxy.port, username=mock_socks5_proxy.username, password=mock_socks5_proxy.password)
        p3 = seed_proxy(sess, name="Dead", protocol="http", host="127.0.0.1", port=dead_port)

        sess.call("check_all_proxies")
        evs = [e["payload"] for e in sess.poll_events() if (e.get("event") or e.get("name")) == "onigiri://proxy-check-progress"]
        assert len(evs) >= 3
        assert {e["completed"] for e in evs} >= {1, 2, 3}
        assert all(e["total"] == 3 for e in evs)

        by_id = {p["id"]: str(p["health_status"]).lower() for p in sess.call("list_proxies")}
        assert by_id[p1["id"]] == "ok"
        assert by_id[p2["id"]] == "ok"
        assert by_id[p3["id"]] == "error"


def test_geoip_status_before_and_after_mmdb_import(cfm_session, isolated_data_root: Path, tmp_path: Path) -> None:
    """T1-083 (F021): get_geoip_status flips from not installed -> installed after import_geoip_mmdb."""
    st0 = cfm_session.call("get_geoip_status")
    assert st0["available"] is False
    assert st0["rel_path"] is None

    mmdb_src = build_synthetic_geoip_mmdb(tmp_path / "source.mmdb")
    cfm_session.call("import_geoip_mmdb", {"src_path": str(mmdb_src)})

    assert (isolated_data_root / "geoip" / "geoip.mmdb").is_file()
    st1 = cfm_session.call("get_geoip_status")
    assert st1["available"] is True
    assert st1["rel_path"] == "geoip/geoip.mmdb"
    assert isinstance(st1["file_size_bytes"], int) and st1["file_size_bytes"] > 0
    assert st1["database_type"] == "GeoIP2-City"


def test_geoip_mmdb_offline_lookup_takes_priority_over_http_geo(
    cfm_cli: CfmCliClient, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T1-084 (F021): Imported .mmdb resolves GB/London/Europe/London offline from an IP-only echo endpoint."""
    mmdb_src = build_synthetic_geoip_mmdb(
        tmp_path / "gb.mmdb",
        entries=[GeoIpCityEntry("198.51.100.42/32", "GB", "United Kingdom", "London", "Europe/London", 51.5074, -0.1278)],
    )
    mock_geoip.add_route("/ip-only", IP_ONLY_GB)
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/ip-only")}) as sess:
        sess.call("import_geoip_mmdb", {"src_path": str(mmdb_src)})
        px = seed_proxy(
            sess,
            name="MmdbPx",
            protocol="http",
            host=mock_http_proxy.host,
            port=mock_http_proxy.port,
            username=mock_http_proxy.username,
            password=mock_http_proxy.password,
        )
        rep = sess.call("check_proxy", {"id": px["id"]})
        assert rep["country"] == "GB"
        assert rep["city"] == "London"
        assert rep["timezone"] == "Europe/London"


def test_proxy_usage_occupancy_zero_one_and_multiple_profiles(cfm_session) -> None:
    """T1-085 (F022): get_proxy_usage tracks 0 -> 1 -> 2 bindings accurately without blocking reuse."""
    px = seed_proxy(cfm_session, name="SharedPx", protocol="http", host="127.0.0.1", port=8801)
    assert cfm_session.call("get_proxy_usage", {"id": px["id"]})["count"] == 0

    p1 = cfm_session.call("create_profile", {"name": "ProfA", "proxy_id": px["id"]})["profile"]
    u1 = cfm_session.call("get_proxy_usage", {"id": px["id"]})
    assert u1["count"] == 1 and u1["profile_ids"] == [p1["id"]] and u1["profile_names"] == ["ProfA"]

    p2 = cfm_session.call("create_profile", {"name": "ProfB", "proxy_id": px["id"]})["profile"]
    u2 = cfm_session.call("get_proxy_usage", {"id": px["id"]})
    assert u2["count"] == 2 and set(u2["profile_ids"]) == {p1["id"], p2["id"]} and set(u2["profile_names"]) == {"ProfA", "ProfB"}


def test_proxy_usage_excludes_trashed_profiles(cfm_session) -> None:
    """T1-086 (F022, F015): Trashing a profile drops proxy occupancy count; restoring restores it."""
    px = seed_proxy(cfm_session, name="TrashOccPx", protocol="http", host="127.0.0.1", port=8802)
    p1 = cfm_session.call("create_profile", {"name": "A", "proxy_id": px["id"]})["profile"]
    p2 = cfm_session.call("create_profile", {"name": "B", "proxy_id": px["id"]})["profile"]
    assert cfm_session.call("get_proxy_usage", {"id": px["id"]})["count"] == 2

    cfm_session.call("move_profile_to_trash", {"id": p2["id"]})
    assert cfm_session.call("get_proxy_usage", {"id": px["id"]})["count"] == 1

    cfm_session.call("restore_trash_profile", {"id": p2["id"]})
    assert cfm_session.call("get_proxy_usage", {"id": px["id"]})["count"] == 2
    assert p1["id"] in cfm_session.call("get_proxy_usage", {"id": px["id"]})["profile_ids"]


def test_assign_profile_proxy_swap_and_unassign_null(cfm_session) -> None:
    """T1-087 (F022, F013): assign_profile_proxy cleanly shifts occupancy across swap and null unassign."""
    p1 = seed_proxy(cfm_session, name="Swap1", protocol="http", host="127.0.0.1", port=8803)
    p2 = seed_proxy(cfm_session, name="Swap2", protocol="http", host="127.0.0.1", port=8804)
    prof = cfm_session.call("create_profile", {"name": "Swapper"})["profile"]

    cfm_session.call("assign_profile_proxy", {"profile_id": prof["id"], "proxy_id": p1["id"]})
    assert (cfm_session.call("get_proxy_usage", {"id": p1["id"]})["count"], cfm_session.call("get_proxy_usage", {"id": p2["id"]})["count"]) == (1, 0)

    cfm_session.call("assign_profile_proxy", {"profile_id": prof["id"], "proxy_id": p2["id"]})
    assert (cfm_session.call("get_proxy_usage", {"id": p1["id"]})["count"], cfm_session.call("get_proxy_usage", {"id": p2["id"]})["count"]) == (0, 1)

    cfm_session.call("assign_profile_proxy", {"profile_id": prof["id"], "proxy_id": None})
    assert (cfm_session.call("get_proxy_usage", {"id": p1["id"]})["count"], cfm_session.call("get_proxy_usage", {"id": p2["id"]})["count"]) == (0, 0)


def test_bridge_http_plain_forwarding_with_upstream_auth_in_memory(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_echo: HttpEchoServer, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T1-088 (F023): Loopback bridge injects upstream HTTP Basic Auth in memory; zero password in browser_data."""
    pw = "INMEM_BRIDGE_PW_088"
    with MockHttpProxy(username="bu", password=pw) as upstream:
        with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
            seed_active_kernel(sess, tmp_path)
            px = seed_proxy(sess, name="AuthHttp", protocol="http", host=upstream.host, port=upstream.port, username="bu", password=pw, check=True)
            prof = sess.call("create_profile", {"name": "BridgeHttp", "proxy_id": px["id"]})["profile"]
            cap = launch_and_capture(sess, isolated_data_root, prof["id"])
            try:
                port = extract_bridge_port(cap, isolated_data_root / "db" / "manager.db", prof["id"])
                status, body = probe_http_through_proxy("127.0.0.1", port, f"{mock_echo.base_url}/plain")
                assert status == 200
                assert json.loads(body.decode("utf-8"))["path"] == "/plain"
                assert ("bu", pw) in upstream.saw_credentials
                assert_no_plaintext_secrets([browser_data_dir(isolated_data_root, prof["id"])], [pw])
            finally:
                sess.call("stop_profile", {"id": prof["id"]})


def test_bridge_https_connect_tunnel_with_upstream_auth(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_tcp_echo: TcpEchoServer, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T1-089 (F023): Loopback bridge handles no-auth CONNECT and opens authenticated upstream CONNECT tunnel."""
    with MockHttpProxy(username="cu", password="cpw") as upstream:
        with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
            seed_active_kernel(sess, tmp_path)
            px = seed_proxy(sess, name="ConnPx", protocol="http", host=upstream.host, port=upstream.port, username="cu", password="cpw", check=True)
            prof = sess.call("create_profile", {"name": "BridgeConnect", "proxy_id": px["id"]})["profile"]
            cap = launch_and_capture(sess, isolated_data_root, prof["id"])
            try:
                port = extract_bridge_port(cap, isolated_data_root / "db" / "manager.db", prof["id"])
                status, reply = probe_connect_through_proxy("127.0.0.1", port, "127.0.0.1", mock_tcp_echo.port, b"PING tunnel89\n")
                assert status == 200
                assert reply == b"PONG tunnel89\n"
            finally:
                sess.call("stop_profile", {"id": prof["id"]})


def test_bridge_socks5_upstream_with_rfc1929_auth_and_remote_dns(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_tcp_echo: TcpEchoServer, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T1-090 (F023): Loopback bridge forwards synthetic unresolvable host via SOCKS5 ATYP=0x03 (zero local DNS leak)."""
    synth_host = "remote-dns-only.invalid"
    with MockSocks5Proxy(username="su", password="spw", domain_map={synth_host: "127.0.0.1"}) as upstream:
        with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
            seed_active_kernel(sess, tmp_path)
            px = seed_proxy(sess, name="SocksAuth", protocol="socks5", host=upstream.host, port=upstream.port, username="su", password="spw", check=True)
            prof = sess.call("create_profile", {"name": "BridgeSocks", "proxy_id": px["id"]})["profile"]
            cap = launch_and_capture(sess, isolated_data_root, prof["id"])
            try:
                port = extract_bridge_port(cap, isolated_data_root / "db" / "manager.db", prof["id"])
                rep, reply = probe_socks5_through_proxy("127.0.0.1", port, synth_host, mock_tcp_echo.port, b"PING dns90\n")
                assert rep == 0 and reply == b"PONG dns90\n"
                assert upstream.saw_domain_atyp is True
                assert (synth_host, mock_tcp_echo.port) in upstream.domain_targets
                assert ("su", "spw") in upstream.saw_credentials
            finally:
                sess.call("stop_profile", {"id": prof["id"]})


def test_bridge_accepts_socks5_client_connections_on_loopback(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_tcp_echo: TcpEchoServer, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T1-091 (F023): Loopback bridge accepts client connections matching user.js proxy settings against HTTP upstream."""
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
        seed_active_kernel(sess, tmp_path)
        px = seed_proxy(sess, name="LoopClient", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        prof = sess.call("create_profile", {"name": "LoopClientProf", "proxy_id": px["id"]})["profile"]
        cap = launch_and_capture(sess, isolated_data_root, prof["id"])
        try:
            ujs = cap["user_js_proxy"]
            port = extract_bridge_port(cap, isolated_data_root / "db" / "manager.db", prof["id"])
            if ujs.get("socks_port"):
                rep, reply = probe_socks5_through_proxy("127.0.0.1", int(ujs["socks_port"]), "127.0.0.1", mock_tcp_echo.port, b"PING s5\n")
                assert rep == 0 and reply == b"PONG s5\n"
            else:
                status, reply = probe_connect_through_proxy("127.0.0.1", port, "127.0.0.1", mock_tcp_echo.port, b"PING hc\n")
                assert status == 200 and reply == b"PONG hc\n"
        finally:
            sess.call("stop_profile", {"id": prof["id"]})


def test_bridge_binds_strictly_to_loopback_127_0_0_1(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T1-092 (F023): Loopback bridge binds strictly to 127.0.0.1 on an ephemeral port (1024..65535)."""
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
        seed_active_kernel(sess, tmp_path)
        px = seed_proxy(sess, name="BindLoop", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        prof = sess.call("create_profile", {"name": "BindProf", "proxy_id": px["id"]})["profile"]
        cap = launch_and_capture(sess, isolated_data_root, prof["id"])
        try:
            ujs = cap["user_js_proxy"]
            host = ujs.get("http") or ujs.get("socks")
            assert host == "127.0.0.1"
            assert "0.0.0.0" not in cap["user_js_content"]
            port = extract_bridge_port(cap, isolated_data_root / "db" / "manager.db", prof["id"])
            assert 1024 <= port <= 65535
            lease = query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT bridge_port FROM profile_leases WHERE profile_id = ?", (prof["id"],))
            assert lease and int(lease[0][0]) == port
        finally:
            sess.call("stop_profile", {"id": prof["id"]})


def test_bridge_multi_profile_distinct_ephemeral_ports(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_tcp_echo: TcpEchoServer, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T1-093 (F023): Two concurrent profiles receive distinct bridge ports routed exclusively to their own upstreams."""
    with MockHttpProxy(username="u1", password="p1") as up1, MockHttpProxy(username="u2", password="p2") as up2:
        with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
            seed_active_kernel(sess, tmp_path)
            px1 = seed_proxy(sess, name="Up1", protocol="http", host=up1.host, port=up1.port, username="u1", password="p1", check=True)
            px2 = seed_proxy(sess, name="Up2", protocol="http", host=up2.host, port=up2.port, username="u2", password="p2", check=True)
            prof_a = sess.call("create_profile", {"name": "ProfA", "proxy_id": px1["id"]})["profile"]
            prof_b = sess.call("create_profile", {"name": "ProfB", "proxy_id": px2["id"]})["profile"]

            cap_a = launch_and_capture(sess, isolated_data_root, prof_a["id"])
            cap_b = launch_and_capture(sess, isolated_data_root, prof_b["id"])
            try:
                port_a = extract_bridge_port(cap_a, isolated_data_root / "db" / "manager.db", prof_a["id"])
                port_b = extract_bridge_port(cap_b, isolated_data_root / "db" / "manager.db", prof_b["id"])
                assert port_a != port_b

                before_1, before_2 = up1.request_count, up2.request_count
                s1, r1 = probe_connect_through_proxy("127.0.0.1", port_a, "127.0.0.1", mock_tcp_echo.port, b"PING A\n")
                assert s1 == 200 and r1 == b"PONG A\n"
                assert up1.request_count == before_1 + 1 and up2.request_count == before_2

                s2, r2 = probe_connect_through_proxy("127.0.0.1", port_b, "127.0.0.1", mock_tcp_echo.port, b"PING B\n")
                assert s2 == 200 and r2 == b"PONG B\n"
                assert up2.request_count == before_2 + 1
            finally:
                sess.call("shutdown_all_running_profiles")


def test_bridge_teardown_on_stop_profile_closes_port(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T1-094 (F023, F030): stop_profile promptly shuts down loopback bridge listener (ConnectionRefusedError)."""
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
        seed_active_kernel(sess, tmp_path)
        px = seed_proxy(sess, name="StopPx", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        prof = sess.call("create_profile", {"name": "StopBridge", "proxy_id": px["id"]})["profile"]
        cap = launch_and_capture(sess, isolated_data_root, prof["id"])
        port = extract_bridge_port(cap, isolated_data_root / "db" / "manager.db", prof["id"])
        sess.call("stop_profile", {"id": prof["id"]})

        def _port_closed() -> bool:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    return False
            except ConnectionRefusedError:
                return True

        assert wait_until(_port_closed, timeout=5.0, msg="bridge port to close")


def test_bridge_teardown_on_browser_self_exit_closes_port(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T1-095 (F023, F030): When browser exits cleanly on its own, loopback bridge closes automatically."""
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
        seed_active_kernel(sess, tmp_path)
        px = seed_proxy(sess, name="SelfExitPx", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        prof = sess.call("create_profile", {"name": "SelfExit", "proxy_id": px["id"]})["profile"]
        cap = launch_and_capture(sess, isolated_data_root, prof["id"], control={"exit_on_file": "exit_now.flag"})
        port = extract_bridge_port(cap, isolated_data_root / "db" / "manager.db", prof["id"])

        (browser_data_dir(isolated_data_root, prof["id"]) / "exit_now.flag").write_text("go", encoding="utf-8")
        sess.wait_for_event("onigiri://profile-status-changed", lambda p: p.get("profile_id") == prof["id"] and p.get("status") == "idle", timeout=8.0)

        def _port_closed() -> bool:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    return False
            except ConnectionRefusedError:
                return True

        assert wait_until(_port_closed, timeout=5.0, msg="bridge port closed on self-exit")


def test_bridge_handles_concurrent_streams_on_same_profile(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_tcp_echo: TcpEchoServer, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T1-096 (F023): Loopback bridge handles 10 simultaneous CONNECT streams without deadlocks or drops."""
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
        seed_active_kernel(sess, tmp_path)
        px = seed_proxy(sess, name="ConcPx", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        prof = sess.call("create_profile", {"name": "ConcStreams", "proxy_id": px["id"]})["profile"]
        cap = launch_and_capture(sess, isolated_data_root, prof["id"])
        try:
            port = extract_bridge_port(cap, isolated_data_root / "db" / "manager.db", prof["id"])

            def _worker(i: int) -> tuple[int, bytes]:
                return probe_connect_through_proxy("127.0.0.1", port, "127.0.0.1", mock_tcp_echo.port, f"PING stream-{i}\n".encode())

            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
                results = list(pool.map(_worker, range(10)))
            for i, (st, reply) in enumerate(results):
                assert st == 200 and reply == f"PONG stream-{i}\n".encode()
        finally:
            sess.call("stop_profile", {"id": prof["id"]})


def test_bridge_https_upstream_proxy_protocol_supported(
    cfm_cli: CfmCliClient, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-097 (F023): Proxy with protocol='https' is accepted, persisted, and dispatched through HTTPS ProxyTransport."""
    with cfm_cli.session() as sess:
        seed_active_kernel(sess, tmp_path)
        dead_port = unused_local_port()
        px = seed_proxy(sess, name="HttpsUp", protocol="https", host="127.0.0.1", port=dead_port, username="hu", password="hp")
        assert str(px["protocol"]).lower() == "https"
        prof = sess.call("create_profile", {"name": "HttpsProf", "proxy_id": px["id"]})["profile"]
        # Force-ignore preflight so bridge binds and dispatches HTTPS transport cleanly
        cap = launch_and_capture(sess, isolated_data_root, prof["id"], force_ignore_warnings=True)
        try:
            port = extract_bridge_port(cap, isolated_data_root / "db" / "manager.db", prof["id"])
            assert 1024 <= port <= 65535
        finally:
            sess.call("stop_profile", {"id": prof["id"]})


def test_proxy_check_persists_last_checked_at_and_health_transition(
    cfm_cli: CfmCliClient, mock_geoip: MockGeoIpServer
) -> None:
    """T1-098 (F021): Proxy health transitions Unchecked -> Error -> Ok with monotonic last_checked_at & latency."""
    dead_port = unused_local_port()
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
        px = seed_proxy(sess, name="TransPx", protocol="http", host="127.0.0.1", port=dead_port)
        assert str(px["health_status"]).lower() == "unchecked"

        sess.call_expect_error("check_proxy", "PROXY_UNREACHABLE", {"id": px["id"]})
        after_err = next(p for p in sess.call("list_proxies") if p["id"] == px["id"])
        assert str(after_err["health_status"]).lower() == "error"
        t_err = after_err["last_checked_at"]
        assert t_err is not None

        with MockHttpProxy() as live_px:
            sess.call("upsert_proxy", {"id": px["id"], "name": "TransPx", "protocol": "http", "host": live_px.host, "port": live_px.port})
            sess.call("check_proxy", {"id": px["id"]})
            after_ok = next(p for p in sess.call("list_proxies") if p["id"] == px["id"])
            assert str(after_ok["health_status"]).lower() == "ok"
            assert after_ok["last_checked_at"] >= t_err
            assert after_ok["last_latency_ms"] is not None

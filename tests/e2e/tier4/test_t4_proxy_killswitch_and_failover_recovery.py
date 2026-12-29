"""Tier 4 Scenario T4-04: Proxy Kill-Switch Incident & Failover Preflight Recovery.

Features: F020, F021, F023, F026, F028, F029, F030, F031.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from harness.cli_client import CfmCliClient
from harness.fs_sqlite import query_manager_db
from harness.scenarios import (
    assert_proxy_probe_rejected_promptly,
    extract_bridge_port,
    launch_and_capture,
    probe_http_through_proxy,
    probe_socks5_through_proxy,
    seed_active_kernel,
    seed_proxy,
)
from mocks.echo_server import HttpEchoServer, TcpEchoServer
from mocks.geoip_server import DE_BERLIN, MockGeoIpServer, US_NEW_YORK
from mocks.http_proxy import MockHttpProxy
from mocks.socks5_proxy import MockSocks5Proxy

pytestmark = [pytest.mark.tier4, pytest.mark.slow]


def test_t4_04_proxy_killswitch_and_failover_recovery(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_echo: HttpEchoServer, mock_tcp_echo: TcpEchoServer, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T4-04: SOCKS5 remote-DNS -> mid-session Kill-Switch (0 direct fallback) -> swap to Berlin HTTP -> TimezoneMismatch -> Force-Ignore & auto-align."""
    remote_dom = "killswitch.remote.test"
    mock_geoip.add_route("/ny", US_NEW_YORK)
    mock_geoip.add_route("/berlin", DE_BERLIN)

    p1_srv = MockSocks5Proxy(username="s1", password="p1", domain_map={remote_dom: "127.0.0.1"})
    p1_srv.start()
    p2_srv = MockHttpProxy(username="h2", password="p2")
    p2_srv.start()
    try:
        # Step 1: Check Proxy 1 against NY GeoIP
        with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/ny")}) as sess:
            seed_active_kernel(sess, tmp_path)
            px1 = seed_proxy(sess, name="NySocks5", protocol="socks5", host=p1_srv.host, port=p1_srv.port, username="s1", password="p1", check=True)
            assert px1["last_timezone"] == "America/New_York"

            prof = sess.call(
                "create_profile",
                {
                    "name": "FailoverOps",
                    "proxy_id": px1["id"],
                    "network_policy": {"auto_proxy_align": True, "timezone_override": "America/New_York", "webrtc_ipv4_only": True},
                },
            )["profile"]
            cap1 = launch_and_capture(sess, isolated_data_root, prof["id"])
            port1 = extract_bridge_port(cap1, isolated_data_root / "db" / "manager.db", prof["id"])
            rep, reply = probe_socks5_through_proxy("127.0.0.1", port1, remote_dom, mock_tcp_echo.port, b"PING s1\n")
            assert rep == 0 and reply == b"PONG s1\n"
            assert p1_srv.saw_domain_atyp is True
            tcp_hits_before = mock_tcp_echo.connections_accepted

            # Mid-session Kill-Switch incident: sever Proxy 1 completely
            p1_srv.set_unreachable()
            for attempt in range(3):
                assert_proxy_probe_rejected_promptly(
                    lambda: probe_socks5_through_proxy("127.0.0.1", port1, "127.0.0.1", mock_tcp_echo.port),
                    forbidden_codes=(0,),
                    context=f"T4-04 SOCKS5 probe #{attempt + 1} after upstream kill",
                )
            assert mock_tcp_echo.connections_accepted == tcp_hits_before, "KILL-SWITCH VIOLATION: direct TCP fallback occurred!"

            sess.call("stop_profile", {"id": prof["id"]})
            assert query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT COUNT(*) FROM profile_leases")[0][0] == 0

        # Step 2: Check Proxy 2 against Berlin GeoIP & failover
        with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/berlin")}) as sess2:
            px2 = seed_proxy(sess2, name="BerlinHttp", protocol="http", host=p2_srv.host, port=p2_srv.port, username="h2", password="p2", check=True)
            assert px2["last_timezone"] == "Europe/Berlin"
            sess2.call("assign_profile_proxy", {"profile_id": prof["id"], "proxy_id": px2["id"]})

            err = sess2.call_expect_error(
                "launch_profile",
                "TIMEZONE_MISMATCH",
                {"id": prof["id"], "opts": {"force_ignore_warnings": False}},
                expected_param_keys=("proxy_tz", "profile_tz"),
            )
            assert err.params["proxy_tz"] == "Europe/Berlin" and err.params["profile_tz"] == "America/New_York"
            assert query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT COUNT(*) FROM profile_leases")[0][0] == 0

            # Recovery (a): Force-Ignore proceeds via Proxy 2
            cap_fi = launch_and_capture(sess2, isolated_data_root, prof["id"], force_ignore_warnings=True)
            port_fi = extract_bridge_port(cap_fi, isolated_data_root / "db" / "manager.db", prof["id"])
            st, body = probe_http_through_proxy("127.0.0.1", port_fi, f"{mock_echo.base_url}/failover-fi")
            assert st == 200 and json.loads(body)["path"] == "/failover-fi"
            sess2.call("stop_profile", {"id": prof["id"]})

            # Recovery (b): Clear manual timezone_override -> auto-aligns to Europe/Berlin without Force-Ignore
            sess2.call(
                "update_profile",
                {"id": prof["id"], "req": {"network_policy": {"auto_proxy_align": True, "timezone_override": None, "webrtc_ipv4_only": True}}},
            )
            cap_auto = launch_and_capture(sess2, isolated_data_root, prof["id"], force_ignore_warnings=False)
            try:
                assert cap_auto["camou_config"]["parsed"]["timezone"] == "Europe/Berlin"
                port_auto = extract_bridge_port(cap_auto, isolated_data_root / "db" / "manager.db", prof["id"])
                st2, _ = probe_http_through_proxy("127.0.0.1", port_auto, f"{mock_echo.base_url}/failover-auto")
                assert st2 == 200
            finally:
                sess2.call("stop_profile", {"id": prof["id"]})
    finally:
        p1_srv.stop()
        p2_srv.stop()

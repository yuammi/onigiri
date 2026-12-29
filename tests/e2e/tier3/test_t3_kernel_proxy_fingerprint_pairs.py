"""Tier 3 Module 3.2: Kernel, Proxy, Bridge Kill-Switch, Fingerprint, Env Chunking & Lease Pairwise Interactions.

Tests T3-13 through T3-30 (18 tests).
"""

from __future__ import annotations

import json
import os
import re
import signal
from pathlib import Path

import pytest

from fixtures.rfc6238_vectors import load_properties_v159
from fixtures.sample_cookies import cookie_editor_json_payload
from harness.cli_client import CfmCliClient
from harness.fs_sqlite import assert_no_plaintext_secrets, build_xpi, query_manager_db
from harness.scenarios import (
    assert_hardware_keys_equal,
    assert_proxy_probe_rejected_promptly,
    browser_data_dir,
    extract_bridge_port,
    launch_and_capture,
    parse_user_js_prefs,
    seed_active_kernel,
    seed_proxy,
    wait_until,
)
from mocks.echo_server import HttpEchoServer, TcpEchoServer
from mocks.geoip_server import JP_TOKYO, MockGeoIpServer, US_NEW_YORK
from mocks.github_releases import MockGitHubReleasesServer
from mocks.http_proxy import MockHttpProxy
from mocks.socks5_proxy import MockSocks5Proxy

pytestmark = pytest.mark.tier3


def test_t3_kernel_range_resume_via_proxy_sha256_switch_launch(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_github: MockGitHubReleasesServer, mock_http_proxy: MockHttpProxy
) -> None:
    """T3-13 (F017xF018xF019xF020xF030): Interrupted download via proxy resumes with Range 206, passes SHA-256, activates & launches."""
    fname = "camoufox-159.0-beta.43-lin.x86_64.zip"
    size = mock_github.get_asset_size("v159.0-beta.43", fname)
    mock_github.interrupt_after_bytes(fname, int(size * 0.45), times=1)

    with cfm_cli.session(env={"CFM_GITHUB_API_BASE": mock_github.base_url}) as sess:
        px = seed_proxy(sess, name="KernelDlPx", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password)
        rels = sess.call("fetch_remote_kernels", {"mirror_url": mock_github.base_url, "proxy_id": px["id"]})
        assert any(r["version"] == "159.0-beta.43" for r in rels)

        sess.call_expect_error("download_kernel", "NETWORK_ERROR", {"version": "159.0-beta.43", "mirror_url": mock_github.base_url, "proxy_id": px["id"]})
        rec = sess.call("download_kernel", {"version": "159.0-beta.43", "mirror_url": mock_github.base_url, "proxy_id": px["id"]})
        assert rec["version"] == "159.0-beta.43"
        assert mock_http_proxy.request_count >= 2
        assert len(mock_github.range_requests_seen) >= 1

        sess.call("set_active_kernel", {"version": "159.0-beta.43"})
        prof = sess.call("create_profile", {"name": "LaunchResumed"})["profile"]
        cap = launch_and_capture(sess, isolated_data_root, prof["id"])
        try:
            assert cap["kernel_version"] == "159.0-beta.43"
        finally:
            sess.call("stop_profile", {"id": prof["id"]})


def test_t3_multi_version_kernel_upgrade_ua_only_sync_vs_pin(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T3-14 (F019xF024xF026xF030): Global switch 158->159 syncs ONLY UA on unpinned profile while pinned stays 158."""
    seed_active_kernel(cfm_session, tmp_path, version="158.0.1-beta.41", set_active=True)
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43", set_active=False)

    pu = cfm_session.call("create_profile", {"name": "UnpinnedU"})["profile"]
    pp = cfm_session.call("create_profile", {"name": "PinnedP", "kernel_version": "158.0.1-beta.41"})["profile"]
    cap_u1 = launch_and_capture(cfm_session, isolated_data_root, pu["id"])
    cap_p1 = launch_and_capture(cfm_session, isolated_data_root, pp["id"])
    cfm_session.call("shutdown_all_running_profiles")

    cfm_session.poll_events()
    cfm_session.call("set_active_kernel", {"version": "159.0-beta.43"})
    ev = cfm_session.wait_for_event("onigiri://kernel-ua-synced", timeout=5.0)
    assert ev["payload"]["affected_profiles"] == 1

    cap_u2 = launch_and_capture(cfm_session, isolated_data_root, pu["id"])
    cap_p2 = launch_and_capture(cfm_session, isolated_data_root, pp["id"])
    cfm_session.call("shutdown_all_running_profiles")

    assert "Firefox/158." in cap_u1["camou_config"]["parsed"]["navigator.userAgent"]
    assert "Firefox/159." in cap_u2["camou_config"]["parsed"]["navigator.userAgent"]
    assert_hardware_keys_equal(cap_u1["camou_config"]["parsed"], cap_u2["camou_config"]["parsed"])

    assert cap_p2["kernel_version"] == "158.0.1-beta.41"
    assert "Firefox/158." in cap_p2["camou_config"]["parsed"]["navigator.userAgent"]
    assert_hardware_keys_equal(cap_p1["camou_config"]["parsed"], cap_p2["camou_config"]["parsed"])


def test_t3_offline_zip_kernel_dynamic_properties_schema_evolution(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T3-15 (F019xF025xF026): Custom kernel properties.json removing an additional key strips both v159 removed + new removed key."""
    all_entries, _, _ = load_properties_v159()
    evolved = [dict(e, removed="160.0") if e["property"] == "instantAnimations" else dict(e) for e in all_entries]
    seed_active_kernel(cfm_session, tmp_path, version="160.0-beta.1", properties_override=evolved)

    overrides = {
        "canvas:seed": 1,
        "audio:seed": 2,
        "webgl:renderer": "old",
        "navigator.languages": ["en-US"],
        "webrtc:proxied": True,
        "cpu:vendor": "OldVendor",
        "instantAnimations": True,
        "webGl:renderer": "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0)",
    }
    prof = cfm_session.call("create_profile", {"name": "SchemaEvolve", "custom_overrides": overrides})["profile"]
    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        cfg = cap["camou_config"]["parsed"]
        for bad in ("canvas:seed", "audio:seed", "webgl:renderer", "navigator.languages", "webrtc:proxied", "cpu:vendor", "instantAnimations"):
            assert bad not in cfg
        assert cfg["webGl:renderer"] == overrides["webGl:renderer"]
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_t3_http_basic_auth_proxy_geoip_launch_bridge_forwarding(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_echo: HttpEchoServer, mock_tcp_echo: TcpEchoServer, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T3-16 (F020xF021xF023xF026xF028xF030): Auth HTTP proxy + NY GeoIP injects timezone/geo/webrtc & forwards via loopback with 0 secret leak."""
    mock_geoip.add_route("/ny", US_NEW_YORK)
    with MockHttpProxy(username="ny_user", password="ny_secret_99") as upstream:
        with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/ny")}) as sess:
            seed_active_kernel(sess, tmp_path)
            px = seed_proxy(sess, name="NyAuth", protocol="http", host=upstream.host, port=upstream.port, username="ny_user", password="ny_secret_99", check=True)
            assert px["last_timezone"] == "America/New_York" and px["last_country"] == "US"
            prof = sess.call("create_profile", {"name": "NyLaunch", "proxy_id": px["id"]})["profile"]
            cap = launch_and_capture(
                sess,
                isolated_data_root,
                prof["id"],
                control={"proxy_probe": {"mode": "http", "url": f"{mock_echo.base_url}/ny-probe"}},
            )
            try:
                cfg = cap["camou_config"]["parsed"]
                assert cfg["timezone"] == "America/New_York"
                assert "geolocation:latitude" in cfg and "webrtc:ipv4" in cfg
                assert_no_plaintext_secrets([browser_data_dir(isolated_data_root, prof["id"])], ["ny_secret_99"])
                assert "ny_secret_99" not in json.dumps(cfg)
                assert len(mock_echo.wait_for_requests(1, timeout=5.0)) >= 1
            finally:
                sess.call("stop_profile", {"id": prof["id"]})


def test_t3_socks5_rfc1929_remote_dns_user_js_and_bridge_forwarding(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_tcp_echo: TcpEchoServer, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T3-17 (F020xF023xF028xF030): SOCKS5 RFC 1929 auth + ATYP=0x03 remote DNS + user.js socks_remote_dns/trr.mode=5."""
    target_host = "canary.remote-dns.test"
    with MockSocks5Proxy(username="s5u", password="s5p", domain_map={target_host: "127.0.0.1"}) as upstream:
        with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
            seed_active_kernel(sess, tmp_path)
            px = seed_proxy(sess, name="S5RemoteDns", protocol="socks5", host=upstream.host, port=upstream.port, username="s5u", password="s5p", check=True)
            prof = sess.call("create_profile", {"name": "S5DnsProf", "proxy_id": px["id"]})["profile"]
            cap = launch_and_capture(
                sess,
                isolated_data_root,
                prof["id"],
                control={"proxy_probe": {"mode": "socks5", "target_host": target_host, "target_port": mock_tcp_echo.port}},
            )
            try:
                prefs = parse_user_js_prefs(cap["user_js_content"])
                assert prefs.get("network.proxy.socks_remote_dns") is True
                assert prefs.get("network.trr.mode") == 5
                assert prefs.get("media.peerconnection.ice.no_host") is not True
                assert cap["policies_json_exists"] is False
                # Wait for probe file written by fake camoufox
                probe_path = browser_data_dir(isolated_data_root, prof["id"]) / "cfm_proxy_probe.json"
                wait_until(probe_path.is_file, timeout=5.0, msg="cfm_proxy_probe.json")
                assert upstream.saw_domain_atyp is True
                assert (target_host, mock_tcp_echo.port) in upstream.domain_targets
            finally:
                sess.call("stop_profile", {"id": prof["id"]})


def test_t3_proxy_occupancy_assign_and_clone_anti_correlation(cfm_session) -> None:
    """T3-18 (F022xF024xF034): Cloning with copy_proxy=true increments proxy occupancy 1->2 while forcing distinct hardware."""
    px = seed_proxy(cfm_session, name="AntiCorrPx", protocol="http", host="127.0.0.1", port=8918)
    pa = cfm_session.call("create_profile", {"name": "AntiA", "proxy_id": px["id"]})["profile"]
    assert cfm_session.call("get_proxy_usage", {"id": px["id"]})["count"] == 1

    pb = cfm_session.call("clone_profile", {"id": pa["id"], "opts": {"new_name": "AntiB", "copy_cookies": False, "copy_proxy": True, "copy_extensions": False}})["profile"]
    u = cfm_session.call("get_proxy_usage", {"id": px["id"]})
    assert u["count"] == 2 and set(u["profile_names"]) == {"AntiA", "AntiB"}

    da = cfm_session.call("get_profile_detail", {"id": pa["id"]})
    db = cfm_session.call("get_profile_detail", {"id": pb["id"]})
    assert db["fingerprint"]["preset_id"] != da["fingerprint"]["preset_id"]
    assert db["fingerprint"]["hardware"] != da["fingerprint"]["hardware"]


def test_t3_geoip_timezone_vs_manual_override_preflight_and_force_ignore(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T3-19 (F021xF026xF029xF031): Tokyo proxy vs Berlin manual override fails TimezoneMismatch, frees lease, then Force-Ignore launches."""
    mock_geoip.add_route("/tokyo", JP_TOKYO)
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/tokyo")}) as sess:
        seed_active_kernel(sess, tmp_path)
        px = seed_proxy(sess, name="TokyoPx", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        prof = sess.call("create_profile", {"name": "TokyoVsBerlin", "proxy_id": px["id"], "network_policy": {"auto_proxy_align": True, "timezone_override": "Europe/Berlin", "webrtc_ipv4_only": True}})["profile"]
        assert "TIMEZONE_MISMATCH" in json.dumps(sess.call("preview_fingerprint_preflight", {"profile_id": prof["id"]}))
        err = sess.call_expect_error("launch_profile", "TIMEZONE_MISMATCH", {"id": prof["id"], "opts": {"force_ignore_warnings": False}}, expected_param_keys=("proxy_tz", "profile_tz"))
        assert err.params["proxy_tz"] == "Asia/Tokyo" and err.params["profile_tz"] == "Europe/Berlin"
        assert query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT COUNT(*) FROM profile_leases")[0][0] == 0

        launch_and_capture(sess, isolated_data_root, prof["id"], force_ignore_warnings=True)
        sess.call("stop_profile", {"id": prof["id"]})


def test_t3_strict_proxy_mode_unassigned_then_assign_healthcheck_launch(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T3-20 (F020xF021xF031): Strict mode rejects unassigned profile, then assigning & checking healthy proxy succeeds."""
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
        seed_active_kernel(sess, tmp_path)
        sess.call("update_settings", {"patch": {"strict_proxy_mode": True}})
        prof = sess.call("create_profile", {"name": "StrictRecover"})["profile"]
        sess.call_expect_error("launch_profile", "PROXY_REQUIRED_IN_STRICT_MODE", {"id": prof["id"], "opts": {"force_ignore_warnings": False}})

        px = seed_proxy(sess, name="RecoverPx", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        sess.call("assign_profile_proxy", {"profile_id": prof["id"], "proxy_id": px["id"]})
        launch_and_capture(sess, isolated_data_root, prof["id"])
        sess.call("stop_profile", {"id": prof["id"]})


def test_t3_proxy_bridge_killswitch_mid_session_zero_direct_fallback(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_echo: HttpEchoServer, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T3-21 (F023xF029xF030): Probe #1 passes via upstream; killing upstream causes probes #2-#4 to fail with 0 direct hits."""
    from harness.scenarios import probe_http_through_proxy

    upstream = MockHttpProxy(username="ks", password="ks")
    upstream.start()
    try:
        with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
            seed_active_kernel(sess, tmp_path)
            px = seed_proxy(sess, name="KsT321", protocol="http", host=upstream.host, port=upstream.port, username="ks", password="ks", check=True)
            prof = sess.call("create_profile", {"name": "KsT321Prof", "proxy_id": px["id"]})["profile"]
            cap = launch_and_capture(sess, isolated_data_root, prof["id"])
            try:
                port = extract_bridge_port(cap, isolated_data_root / "db" / "manager.db", prof["id"])
                st1, _ = probe_http_through_proxy("127.0.0.1", port, f"{mock_echo.base_url}/p1")
                assert st1 == 200
                hits_after_p1 = len(mock_echo.requests)

                upstream.set_unreachable()
                for n in (2, 3, 4):
                    assert_proxy_probe_rejected_promptly(
                        lambda n=n: probe_http_through_proxy("127.0.0.1", port, f"{mock_echo.base_url}/p{n}"),
                        forbidden_codes=(200,),
                        context=f"T3-21 probe #{n} after upstream kill",
                    )
                assert len(mock_echo.requests) == hits_after_p1
            finally:
                sess.call("stop_profile", {"id": prof["id"]})
    finally:
        upstream.stop()


def test_t3_ubo_toggle_plus_global_and_per_profile_xpi_addons(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T3-22 (F026xF030xF033): Profile A mounts [UBO, ExtGlobal, ExtOpt]; Profile B mounts ONLY [ExtGlobal]."""
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43")
    eg = cfm_session.call("import_extension_xpi", {"xpi_path": str(build_xpi(tmp_path / "eg.xpi", manifest={"manifest_version": 3, "name": "ExtGlobal", "version": "1.0", "browser_specific_settings": {"gecko": {"id": "eg@t.dev"}}}))})
    eo = cfm_session.call("import_extension_xpi", {"xpi_path": str(build_xpi(tmp_path / "eo.xpi", manifest={"manifest_version": 3, "name": "ExtOpt", "version": "1.0", "browser_specific_settings": {"gecko": {"id": "eo@t.dev"}}}))})
    cfm_session.call("set_extension_default", {"id": eg["id"], "enabled": True})

    pa = cfm_session.call("create_profile", {"name": "AddonsA"})["profile"]
    pb = cfm_session.call("create_profile", {"name": "AddonsB"})["profile"]
    cfm_session.call("set_profile_extensions", {"profile_id": pa["id"], "extension_ids": [eg["id"], eo["id"]], "ubo_enabled": True})
    cfm_session.call("set_profile_extensions", {"profile_id": pb["id"], "extension_ids": [eg["id"]], "ubo_enabled": False})

    cap_a = launch_and_capture(cfm_session, isolated_data_root, pa["id"])
    cap_b = launch_and_capture(cfm_session, isolated_data_root, pb["id"])
    cfm_session.call("shutdown_all_running_profiles")

    a_paths = [Path(x).resolve() for x in cap_a["camou_config"]["parsed"]["addons"]]
    b_paths = [Path(x).resolve() for x in cap_b["camou_config"]["parsed"]["addons"]]
    ubo_p = (isolated_data_root / "kernels" / "camoufox-159.0-beta.43" / "addons" / "UBO").resolve()
    eg_p = (isolated_data_root / eg["dir_rel_path"]).resolve()
    eo_p = (isolated_data_root / eo["dir_rel_path"]).resolve()

    assert len(a_paths) == len(set(a_paths))
    assert {ubo_p, eg_p, eo_p} <= set(a_paths)
    assert set(b_paths) == {eg_p}


def test_t3_linux_fontconfig_file_spoofed_windows_preset(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T3-23 (F024xF028xF030): Windows preset on Linux generates FONTCONFIG_FILE targeting fonts/win without root fonts/."""
    seed_active_kernel(cfm_session, tmp_path)
    win_p = cfm_session.call("list_device_presets", {"target_os": "windows"})[0]
    prof = cfm_session.call("create_profile", {"name": "WinFc", "target_os": "windows", "preset_id": win_p["preset_id"]})["profile"]
    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        fc = cap["env"]["FONTCONFIG_FILE"]
        assert fc and Path(fc).is_file()
        dirs = re.findall(r"<dir>([^<]+)</dir>", cap["fontconfig_content"] or "")
        assert any("fonts/win" in d for d in dirs)
        assert not any(d.rstrip("/").endswith("/fonts") for d in dirs)
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_t3_multibyte_utf8_chunking_startup_urls_and_cli_flags(
    cfm_cli: CfmCliClient, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T3-24 (F026xF027xF030): Multi-byte UTF-8 >32KB + startup URLs + parent CAMOU_CONFIG_99 poison all handled cleanly."""
    with cfm_cli.session(preserve_camou_env={"CAMOU_CONFIG_99": "STALE_POISON"}) as sess:
        seed_active_kernel(sess, tmp_path)
        fonts = [f"中文字体🦊_{i:04d}" for i in range(1600)]
        urls = ["https://ads.google.com", "https://mail.google.com"]
        prof = sess.call("create_profile", {"name": "ChunkUrls", "startup_urls": urls, "custom_overrides": {"fonts": fonts}})["profile"]
        cap = launch_and_capture(sess, isolated_data_root, prof["id"])
        try:
            assert "-new-instance" in cap["argv"] and "-no-remote" in cap["argv"] and cap["argv"][-2:] == urls
            assert cap["env"]["MOZ_NEW_INSTANCE"] == "1"
            assert "CAMOU_CONFIG_99" not in cap["env"]["all_camou_keys"]
            assert cap["camou_config"]["contiguous"] is True and len(cap["camou_config"]["chunks"]) >= 2
            assert cap["camou_config"]["parsed"]["fonts"] == fonts
            if cap["camou_prefs"]["chunks"]:
                assert cap["camou_prefs"]["all_ascii"] is True
        finally:
            sess.call("stop_profile", {"id": prof["id"]})


def test_t3_concurrent_two_profiles_two_proxies_independent_isolation(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_tcp_echo: TcpEchoServer, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T3-25 (F023xF029xF030): Stopping Profile 1 closes bridge 1 & lease 1 while Profile 2 & bridge 2 continue forwarding."""
    from harness.scenarios import probe_connect_through_proxy

    with MockHttpProxy(username="u1", password="p1") as up1, MockHttpProxy(username="u2", password="p2") as up2:
        with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
            seed_active_kernel(sess, tmp_path)
            px1 = seed_proxy(sess, name="Iso1", protocol="http", host=up1.host, port=up1.port, username="u1", password="p1", check=True)
            px2 = seed_proxy(sess, name="Iso2", protocol="http", host=up2.host, port=up2.port, username="u2", password="p2", check=True)
            p1 = sess.call("create_profile", {"name": "IsoP1", "proxy_id": px1["id"]})["profile"]
            p2 = sess.call("create_profile", {"name": "IsoP2", "proxy_id": px2["id"]})["profile"]

            cap1 = launch_and_capture(sess, isolated_data_root, p1["id"])
            cap2 = launch_and_capture(sess, isolated_data_root, p2["id"])
            try:
                port1 = extract_bridge_port(cap1, isolated_data_root / "db" / "manager.db", p1["id"])
                port2 = extract_bridge_port(cap2, isolated_data_root / "db" / "manager.db", p2["id"])
                assert port1 != port2 and cap1["pid"] != cap2["pid"]
                assert {p1["id"], p2["id"]} <= set(sess.call("get_running_profile_ids"))

                sess.call("stop_profile", {"id": p1["id"]})
                assert sess.call("get_running_profile_ids") == [p2["id"]]
                st2, rep2 = probe_connect_through_proxy("127.0.0.1", port2, "127.0.0.1", mock_tcp_echo.port, b"PING still-up\n")
                assert st2 == 200 and rep2 == b"PONG still-up\n"
            finally:
                sess.call("shutdown_all_running_profiles")


def test_t3_duplicate_launch_race_and_zombie_sigkill_self_healing(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T3-26 (F029xF030xF032): Duplicate launch fails ProfileAlreadyRunning; SIGKILL self-heals enabling cookie import & relaunch."""
    seed_active_kernel(cfm_session, tmp_path)
    prof = cfm_session.call("create_profile", {"name": "SigkillCookies"})["profile"]
    cap1 = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    cfm_session.call_expect_error("launch_profile", "PROFILE_ALREADY_RUNNING", {"id": prof["id"], "opts": {"force_ignore_warnings": True}})

    os.kill(int(cap1["pid"]), signal.SIGKILL)
    cfm_session.wait_for_event("onigiri://profile-status-changed", lambda p: p.get("profile_id") == prof["id"] and p.get("status") in ("crashed", "idle"), timeout=8.0)

    cfm_session.call("import_profile_cookies", {"profile_id": prof["id"], "format": "json", "mode": "merge", "content": cookie_editor_json_payload()})
    cap2 = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        assert cap2["pid"] != cap1["pid"]
        d = cfm_session.call("get_profile_detail", {"id": prof["id"]})
        assert d.get("profile", d)["launch_count"] == 2
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_t3_kernel_delete_guard_running_vs_stopped(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T3-27 (F019xF029xF030): Deleting pinned kernel fails KernelInUse while running, then succeeds after stop."""
    seed_active_kernel(cfm_session, tmp_path, version="158.0.1-beta.41", set_active=False)
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43", set_active=True)
    prof = cfm_session.call("create_profile", {"name": "PinDelGuard", "kernel_version": "158.0.1-beta.41"})["profile"]
    launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        cfm_session.call_expect_error("delete_kernel", "KERNEL_IN_USE", {"version": "158.0.1-beta.41"}, expected_param_keys=("version", "count"))
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})

    cfm_session.call("delete_kernel", {"version": "158.0.1-beta.41"})
    assert not (isolated_data_root / "kernels" / "camoufox-158.0.1-beta.41").exists()


def test_t3_custom_mirror_proxy_download_and_font_bundle_filtering(
    cfm_cli: CfmCliClient, mock_github: MockGitHubReleasesServer, mock_http_proxy: MockHttpProxy
) -> None:
    """T3-28 (F017xF018xF020): Mirror + proxy release fetch rejects font-bundle-v1/v4/drafts and downloads v159 with SHA-256."""
    with cfm_cli.session() as sess:
        px = seed_proxy(sess, name="MirrorPx", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password)
        mirror = mock_github.mirror_url("/mirror")
        rels = sess.call("fetch_remote_kernels", {"mirror_url": mirror, "proxy_id": px["id"]})
        versions = {r["version"] for r in rels}
        assert "159.0-beta.43" in versions
        assert "152.0.4-beta.31" not in versions and "font-bundle-v4" not in versions and "160.0-draft.1" not in versions

        rec = sess.call("download_kernel", {"version": "159.0-beta.43", "mirror_url": mirror, "proxy_id": px["id"]})
        assert rec["version"] == "159.0-beta.43"
        assert mock_http_proxy.request_count >= 2


def test_t3_locale_region_mismatch_and_preset_coherence_invariants(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T3-29 (F021xF024xF026xF031): All presets meet coherence invariants; DE locale vs US proxy fails LocaleRegionMismatch then Force-Ignores."""
    mock_geoip.add_route("/us", US_NEW_YORK)
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/us")}) as sess:
        seed_active_kernel(sess, tmp_path)
        presets = sess.call("list_device_presets", {"target_os": None})
        assert isinstance(presets, list) and len(presets) >= 3, f"Expected >=3 device presets, got {presets!r}"
        for preset in presets:
            assert preset["preset_id"] and preset["display_label"] and preset["gpu_summary"]
            detail = sess.call(
                "create_profile",
                {
                    "name": f"T329Preset-{preset['preset_id']}",
                    "target_os": preset["target_os"],
                    "preset_id": preset["preset_id"],
                },
            )
            hw = detail["fingerprint"]["hardware"]
            assert hw["preset_id"] == preset["preset_id"]
            assert hw["target_os"] == preset["target_os"]
            props = hw["properties"]
            assert props["screen.colorDepth"] in (24, 30)
            assert (props["window.outerHeight"] - props["window.innerHeight"]) >= 86
            assert "navigator.deviceMemory" not in props
            voices = props.get("voices", [])
            assert isinstance(voices, list)
            if not voices:
                assert props.get("voices:blockIfNotDefined") is True, (
                    f"Preset {preset.get('preset_id')!r} has empty voices without voices:blockIfNotDefined=True"
                )
            for v in voices:
                assert isinstance(v, dict) and {"lang", "name", "voiceUri", "isDefault", "isLocalService"} <= set(v.keys())

        px = seed_proxy(sess, name="UsLocPx", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        prof = sess.call("create_profile", {"name": "DeVsUs", "proxy_id": px["id"], "network_policy": {"auto_proxy_align": True, "locale_region_override": "DE", "webrtc_ipv4_only": True}})["profile"]
        sess.call_expect_error("launch_profile", "LOCALE_REGION_MISMATCH", {"id": prof["id"], "opts": {"force_ignore_warnings": False}})
        launch_and_capture(sess, isolated_data_root, prof["id"], force_ignore_warnings=True)
        sess.call("stop_profile", {"id": prof["id"]})


def test_t3_user_js_preserves_custom_prefs_and_no_enterprise_policies(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T3-30 (F028xF030): Custom user.js survives proxied->direct mode switch and zero distribution/policies.json created."""
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
        seed_active_kernel(sess, tmp_path, version="159.0-beta.43")
        px = seed_proxy(sess, name="SwitchPx", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        prof = sess.call("create_profile", {"name": "UserJsSwitch", "proxy_id": px["id"]})["profile"]
        ujs = browser_data_dir(isolated_data_root, prof["id"]) / "user.js"
        custom_line = 'user_pref("custom.user.bookmark_bar", true);'
        ujs.write_text(custom_line + "\n", encoding="utf-8")

        cap1 = launch_and_capture(sess, isolated_data_root, prof["id"])
        assert parse_user_js_prefs(cap1["user_js_content"]).get("network.proxy.type") == 1
        sess.call("stop_profile", {"id": prof["id"]})

        sess.call("assign_profile_proxy", {"profile_id": prof["id"], "proxy_id": None})
        cap2 = launch_and_capture(sess, isolated_data_root, prof["id"])
        sess.call("stop_profile", {"id": prof["id"]})

        assert custom_line in ujs.read_text(encoding="utf-8")
        assert parse_user_js_prefs(cap2["user_js_content"]).get("network.proxy.type", 0) == 0
        assert not (isolated_data_root / "kernels" / "camoufox-159.0-beta.43" / "distribution" / "policies.json").exists()

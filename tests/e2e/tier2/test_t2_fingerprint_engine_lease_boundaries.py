"""Tier 2 Module 2.5: Fingerprint Chunking, 65-Key Schema Filter, Preflight Conflicts, user.js & Dual Lease/Crash Boundaries.

Tests T2-091 through T2-118 (28 tests).
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import signal
import socket
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

from fixtures.rfc6238_vectors import load_properties_v159
from harness.cli_client import CfmCliClient
from harness.fs_sqlite import assert_no_plaintext_secrets, query_manager_db
from harness.scenarios import (
    browser_data_dir,
    extract_bridge_port,
    launch_and_capture,
    parse_user_js_prefs,
    pid_is_alive,
    seed_active_kernel,
    seed_proxy,
    wait_until,
)
from mocks.geoip_server import MockGeoIpServer, US_NEW_YORK
from mocks.http_proxy import MockHttpProxy

pytestmark = pytest.mark.tier2


def test_camou_config_utf8_multibyte_cjk_emoji_exact_2047_boundary(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-091 (F027, E03): Multi-byte CJK & Emoji strings crossing 2047B and 32767B boundaries split strictly on char boundaries."""
    seed_active_kernel(cfm_session, tmp_path)
    # Build >35 KB fonts list dense with 3-byte CJK and 4-byte Emoji across exact boundaries
    fonts = [f"字体🦊Font_{i:04d}_测试🔥" for i in range(1300)]
    prof = cfm_session.call("create_profile", {"name": "Utf8Boundary", "custom_overrides": {"fonts": fonts}})["profile"]
    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        cc = cap["camou_config"]
        assert len(cc["chunks"]) >= 2
        assert cc["contiguous"] is True
        for ch in cc["chunks"]:
            assert ch["utf8_valid"] is True
            assert "\ufffd" not in ch["value"]
            assert 1 <= ch["byte_len"] <= 32767
        assert cc["parsed"]["fonts"] == fonts
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_camou_config_clears_inherited_parent_env_vars(
    cfm_cli: CfmCliClient, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-092 (F027): Inherited parent CAMOU_CONFIG, CAMOU_CONFIG_1/2/99 are stripped before spawning child."""
    poison = {
        "CAMOU_CONFIG": '{"poison":true}',
        "CAMOU_CONFIG_1": "STALE_1",
        "CAMOU_CONFIG_2": "STALE_2",
        "CAMOU_CONFIG_99": "STALE_99",
    }
    with cfm_cli.session(preserve_camou_env=poison) as sess:
        seed_active_kernel(sess, tmp_path)
        prof = sess.call("create_profile", {"name": "ClearPoisonEnv"})["profile"]
        cap = launch_and_capture(sess, isolated_data_root, prof["id"])
        try:
            assert cap["env"]["has_unindexed_camou_config"] is False
            assert "CAMOU_CONFIG_99" not in cap["env"]["all_camou_keys"]
            assert cap["camou_config"]["contiguous"] is True
            assert "poison" not in (cap["camou_config"]["parsed"] or {})
        finally:
            sess.call("stop_profile", {"id": prof["id"]})


def test_camou_config_zero_empty_chunks_or_skipped_indices(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-093 (F027): Small, medium, and >65KB configs always emit contiguous 1..N non-empty chunks."""
    seed_active_kernel(cfm_session, tmp_path)
    for idx, count in enumerate((1, 200, 3000)):
        fonts = [f"FontCheck_{i:04d}_abcdef" for i in range(count)]
        prof = cfm_session.call("create_profile", {"name": f"ChunkSize-{idx}", "custom_overrides": {"fonts": fonts}})["profile"]
        cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
        try:
            cc = cap["camou_config"]
            assert cc["contiguous"] is True and cc["all_non_empty"] is True
            assert cc["indices"] == list(range(1, len(cc["chunks"]) + 1))
            assert cc["parsed"]["fonts"] == fonts
        finally:
            cfm_session.call("stop_profile", {"id": prof["id"]})


def test_properties_filter_strips_all_65_removed_v159_keys(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-094 (F025, E04): Injecting ALL 65 removed keys from properties_v159.json strips 100% while preserving webGl:renderer."""
    seed_active_kernel(cfm_session, tmp_path)
    _, _, removed_entries = load_properties_v159()
    assert len(removed_entries) == 65

    type_defaults = {
        "str": "deprecated_val",
        "uint": 42,
        "int": 1,
        "double": 1.5,
        "bool": True,
        "array": ["deprecated"],
        "dict": {"deprecated": True},
    }
    overrides = {e["property"]: type_defaults.get(e["type"], "x") for e in removed_entries}
    overrides["webGl:renderer"] = "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11 vs_5_0 ps_5_0)"

    prof = cfm_session.call("create_profile", {"name": "StripAll65", "custom_overrides": overrides})["profile"]
    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        cfg = cap["camou_config"]["parsed"]
        leaked = [e["property"] for e in removed_entries if e["property"] in cfg]
        assert leaked == [], f"Removed v159 keys leaked into CAMOU_CONFIG: {leaked!r}"
        assert cfg["webGl:renderer"] == overrides["webGl:renderer"]
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_properties_filter_strips_unknown_keys_like_device_memory(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-095 (F025, E04): Unknown keys navigator.deviceMemory and unknown:custom are stripped cleanly before spawn."""
    seed_active_kernel(cfm_session, tmp_path)
    prof = cfm_session.call(
        "create_profile",
        {"name": "StripUnknown", "custom_overrides": {"navigator.deviceMemory": 8, "unknown:custom": "x", "showcursor": True}},
    )["profile"]
    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        cfg = cap["camou_config"]["parsed"]
        assert "navigator.deviceMemory" not in cfg
        assert "unknown:custom" not in cfg
        assert cfg.get("showcursor") is True
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_properties_filter_invalid_override_type_rejected(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-096 (F025, InvalidFingerprintOverride): Wrong JSON types for live keys fail with InvalidFingerprintOverride(key, expected_type)."""
    seed_active_kernel(cfm_session, tmp_path)
    bad_cases = [
        {"navigator.hardwareConcurrency": "eight"},
        {"screen.width": -100},
        {"network:ipv4Only": 123},
        {"fonts": "Arial"},
    ]
    for idx, overrides in enumerate(bad_cases):
        prof = cfm_session.call("create_profile", {"name": f"BadType-{idx}", "custom_overrides": overrides})["profile"]
        cfm_session.call_expect_error(
            "launch_profile",
            "INVALID_FINGERPRINT_OVERRIDE",
            {"id": prof["id"], "opts": {"force_ignore_warnings": True}},
            expected_param_keys=("key", "expected_type"),
        )
    assert query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT COUNT(*) FROM profile_leases")[0][0] == 0


def test_preset_not_found_on_create_and_update(cfm_session) -> None:
    """T2-097 (F024, PresetNotFound): Unknown preset_id fails on create_profile and update_profile with PresetNotFound."""
    cfm_session.call_expect_error(
        "create_profile",
        "PRESET_NOT_FOUND",
        {"name": "BadPreset", "preset_id": "win99_quantum_gpu"},
        expected_param_keys=("preset_id",),
    )
    prof = cfm_session.call("create_profile", {"name": "GoodProf"})["profile"]
    cfm_session.call_expect_error(
        "update_profile",
        "PRESET_NOT_FOUND",
        {"id": prof["id"], "req": {"preset_id": "win99_quantum_gpu"}},
        expected_param_keys=("preset_id",),
    )


def test_geolocation_always_injects_explicit_timezone_anti_leak(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T2-098 (F026, E10): Whenever geolocation coords are injected, timezone is ALWAYS explicitly non-empty."""
    mock_geoip.add_route("/ny", US_NEW_YORK)
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/ny")}) as sess:
        seed_active_kernel(sess, tmp_path)
        px = seed_proxy(sess, name="GeoTzPx", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        prof = sess.call(
            "create_profile",
            {
                "name": "GeoAntiLeak",
                "proxy_id": px["id"],
                "network_policy": {
                    "auto_proxy_align": True,
                    "geolocation_override": {"latitude": 40.7128, "longitude": -74.0060, "accuracy": 25.0},
                    "webrtc_ipv4_only": True,
                },
            },
        )["profile"]
        cap = launch_and_capture(sess, isolated_data_root, prof["id"])
        try:
            cfg = cap["camou_config"]["parsed"]
            assert "geolocation:latitude" in cfg and "geolocation:longitude" in cfg
            assert isinstance(cfg.get("timezone"), str) and len(cfg["timezone"]) > 0
        finally:
            sess.call("stop_profile", {"id": prof["id"]})


def test_manual_timezone_conflict_intercepts_and_releases_lease(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T2-099 (F026, F031, E11, TimezoneMismatch): Berlin manual tz vs New York proxy intercepts and releases lease."""
    mock_geoip.add_route("/ny", US_NEW_YORK)
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/ny")}) as sess:
        seed_active_kernel(sess, tmp_path)
        px = seed_proxy(sess, name="NyPx99", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        prof = sess.call(
            "create_profile",
            {"name": "TzConflict", "proxy_id": px["id"], "network_policy": {"auto_proxy_align": True, "timezone_override": "Europe/Berlin", "webrtc_ipv4_only": True}},
        )["profile"]
        err = sess.call_expect_error(
            "launch_profile",
            "TIMEZONE_MISMATCH",
            {"id": prof["id"], "opts": {"force_ignore_warnings": False}},
            expected_param_keys=("proxy_tz", "profile_tz"),
        )
        assert err.params["proxy_tz"] == "America/New_York"
        assert err.params["profile_tz"] == "Europe/Berlin"
        assert query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT COUNT(*) FROM profile_leases")[0][0] == 0


def test_manual_timezone_conflict_force_ignore_proceeds(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T2-100 (F026, F031, E11): Force Ignore on timezone mismatch launches cleanly with pinned timezone applied."""
    mock_geoip.add_route("/ny", US_NEW_YORK)
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/ny")}) as sess:
        seed_active_kernel(sess, tmp_path)
        px = seed_proxy(sess, name="NyPx100", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        prof = sess.call(
            "create_profile",
            {"name": "TzForce", "proxy_id": px["id"], "network_policy": {"auto_proxy_align": True, "timezone_override": "Europe/Berlin", "webrtc_ipv4_only": True}},
        )["profile"]
        cap = launch_and_capture(sess, isolated_data_root, prof["id"], force_ignore_warnings=True)
        try:
            assert cap["camou_config"]["parsed"]["timezone"] == "Europe/Berlin"
        finally:
            sess.call("stop_profile", {"id": prof["id"]})


def test_manual_locale_region_conflict_intercepts_and_releases_lease(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T2-101 (F026, F031, LocaleRegionMismatch): Manual locale_region_override='DE' vs US proxy intercepts & frees lease."""
    mock_geoip.add_route("/ny", US_NEW_YORK)
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/ny")}) as sess:
        seed_active_kernel(sess, tmp_path)
        px = seed_proxy(sess, name="UsPx101", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        prof = sess.call(
            "create_profile",
            {"name": "LocConflict", "proxy_id": px["id"], "network_policy": {"auto_proxy_align": True, "locale_region_override": "DE", "webrtc_ipv4_only": True}},
        )["profile"]
        err = sess.call_expect_error(
            "launch_profile",
            "LOCALE_REGION_MISMATCH",
            {"id": prof["id"], "opts": {"force_ignore_warnings": False}},
            expected_param_keys=("proxy_country", "profile_region"),
        )
        assert err.params["proxy_country"] == "US" and err.params["profile_region"] == "DE"
        assert query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT COUNT(*) FROM profile_leases")[0][0] == 0


def test_manual_locale_region_conflict_force_ignore_proceeds(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T2-102 (F026, F031): Force Ignore on locale region mismatch proceeds to Running cleanly."""
    mock_geoip.add_route("/ny", US_NEW_YORK)
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/ny")}) as sess:
        seed_active_kernel(sess, tmp_path)
        px = seed_proxy(sess, name="UsPx102", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        prof = sess.call(
            "create_profile",
            {"name": "LocForce", "proxy_id": px["id"], "network_policy": {"auto_proxy_align": True, "locale_region_override": "DE", "webrtc_ipv4_only": True}},
        )["profile"]
        cap = launch_and_capture(sess, isolated_data_root, prof["id"], force_ignore_warnings=True)
        try:
            assert cap["camou_config"]["parsed"]["locale:region"] == "DE"
        finally:
            sess.call("stop_profile", {"id": prof["id"]})


def test_preview_fingerprint_preflight_surfaces_conflicts_without_spawning(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T2-103 (F026, F031): preview_fingerprint_preflight reports TimezoneMismatch, LocaleRegionMismatch, and ProxyRequiredInStrictMode without spawning."""
    mock_geoip.add_route("/ny", US_NEW_YORK)
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/ny")}) as sess:
        seed_active_kernel(sess, tmp_path)
        px = seed_proxy(sess, name="PrevPx", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        p_tz = sess.call("create_profile", {"name": "PTz", "proxy_id": px["id"], "network_policy": {"auto_proxy_align": True, "timezone_override": "Asia/Tokyo", "webrtc_ipv4_only": True}})["profile"]
        p_loc = sess.call("create_profile", {"name": "PLoc", "proxy_id": px["id"], "network_policy": {"auto_proxy_align": True, "locale_region_override": "JP", "webrtc_ipv4_only": True}})["profile"]
        p_strict = sess.call("create_profile", {"name": "PStrict", "network_policy": {"auto_proxy_align": True, "strict_proxy": True, "webrtc_ipv4_only": True}})["profile"]

        for pid, expected_code in (
            (p_tz["id"], "TIMEZONE_MISMATCH"),
            (p_loc["id"], "LOCALE_REGION_MISMATCH"),
            (p_strict["id"], "PROXY_REQUIRED_IN_STRICT_MODE"),
        ):
            prev = sess.call("preview_fingerprint_preflight", {"profile_id": pid})
            assert expected_code in json.dumps(prev), f"Expected {expected_code} in preflight preview: {prev!r}"
        assert query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT COUNT(*) FROM profile_leases")[0][0] == 0


def test_user_js_never_overrides_ice_no_host_to_true(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T2-104 (F028): Neither proxied nor non-proxied launches ever write media.peerconnection.ice.no_host=true."""
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
        seed_active_kernel(sess, tmp_path)
        px = seed_proxy(sess, name="IcePx", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        p1 = sess.call("create_profile", {"name": "IceProxied", "proxy_id": px["id"]})["profile"]
        p2 = sess.call("create_profile", {"name": "IceDirect"})["profile"]
        for pid in (p1["id"], p2["id"]):
            cap = launch_and_capture(sess, isolated_data_root, pid)
            try:
                assert parse_user_js_prefs(cap["user_js_content"]).get("media.peerconnection.ice.no_host") is not True
            finally:
                sess.call("stop_profile", {"id": pid})


def test_user_js_preserves_multiline_user_comments_and_prefs_across_5_launches(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-105 (F028): User comments & prefs above and below Manager markers survive 5 launches with strictly 1 Manager block."""
    seed_active_kernel(cfm_session, tmp_path)
    prof = cfm_session.call("create_profile", {"name": "FiveLaunches"})["profile"]
    ujs = browser_data_dir(isolated_data_root, prof["id"]) / "user.js"
    top_comment = "// TOP USER COMMENT\nuser_pref(\"user.top\", 1);"
    bot_comment = "// BOTTOM USER COMMENT\nuser_pref(\"user.bottom\", true);"
    ujs.write_text(f"{top_comment}\n\n{bot_comment}\n", encoding="utf-8")

    for _ in range(5):
        launch_and_capture(cfm_session, isolated_data_root, prof["id"])
        cfm_session.call("stop_profile", {"id": prof["id"]})

    txt = ujs.read_text(encoding="utf-8")
    assert top_comment in txt and bot_comment in txt
    assert txt.count("network.trr.mode") == 1


def test_user_js_never_contains_upstream_proxy_credentials(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T2-106 (F028, F023): Scanning entire browser_data/ finds zero occurrences of upstream proxy username or password."""
    canary_pw = "USERJS_CANARY_PW_999"
    canary_user = "USERJS_CANARY_USER_999"
    with MockHttpProxy(username=canary_user, password=canary_pw) as upstream:
        with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
            seed_active_kernel(sess, tmp_path)
            px = seed_proxy(sess, name="NoCredJs", protocol="http", host=upstream.host, port=upstream.port, username=canary_user, password=canary_pw, check=True)
            prof = sess.call("create_profile", {"name": "NoCredProf", "proxy_id": px["id"]})["profile"]
            launch_and_capture(sess, isolated_data_root, prof["id"])
            try:
                assert_no_plaintext_secrets([browser_data_dir(isolated_data_root, prof["id"])], [canary_pw, canary_user])
            finally:
                sess.call("stop_profile", {"id": prof["id"]})


def test_concurrent_duplicate_launch_race_exactly_one_winner(
    cfm_cli: CfmCliClient, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-107 (F029, E08, ProfileAlreadyRunning): 5 simultaneous launch_profile calls yield strictly 1 winner and 4 ProfileAlreadyRunning."""
    with cfm_cli.session() as setup:
        seed_active_kernel(setup, tmp_path)
        prof = setup.call("create_profile", {"name": "RaceLaunch"})["profile"]

    sessions = [cfm_cli.session() for _ in range(5)]
    for s in sessions:
        s.start()
    try:
        def _attempt(s):
            return s.call_raw("launch_profile", {"id": prof["id"], "opts": {"force_ignore_warnings": True}})

        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
            results = list(pool.map(_attempt, sessions))

        winners = [r for r in results if r.ok]
        losers = [r for r in results if not r.ok]
        assert len(winners) == 1, f"Expected strictly 1 winner, got {len(winners)}"
        assert len(losers) == 4
        assert all(r.error is not None and r.error.code == "PROFILE_ALREADY_RUNNING" for r in losers)
    finally:
        for s in sessions:
            s.close()


def test_second_launch_while_running_returns_profile_already_running_with_pid(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-108 (F029, E08, ProfileAlreadyRunning): Second launch while running returns ProfileAlreadyRunning with exact live PID."""
    seed_active_kernel(cfm_session, tmp_path)
    prof = cfm_session.call("create_profile", {"name": "DupLaunch"})["profile"]
    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        err = cfm_session.call_expect_error(
            "launch_profile",
            "PROFILE_ALREADY_RUNNING",
            {"id": prof["id"], "opts": {"force_ignore_warnings": True}},
            expected_param_keys=("profile_id", "pid"),
        )
        assert err.params["profile_id"] == prof["id"]
        assert int(err.params["pid"]) == int(cap["pid"])
        assert pid_is_alive(int(cap["pid"]))
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_zombie_lease_dead_pid_auto_reclaimed_without_deadlock(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-109 (F029, E07): Stale SQLite lease referencing dead PID + leftover profile.lock is auto-reclaimed cleanly."""
    seed_active_kernel(cfm_session, tmp_path)
    prof = cfm_session.call("create_profile", {"name": "ZombieDeadPid"})["profile"]

    # Spawn short-lived child to get a guaranteed dead PID
    dead_proc = subprocess.Popen([sys.executable, "-c", "pass"])
    dead_proc.wait(timeout=5)
    dead_pid = dead_proc.pid

    now_ms = int(time.time() * 1000)
    conn = sqlite3.connect(str(isolated_data_root / "db" / "manager.db"))
    try:
        conn.execute(
            "INSERT INTO profile_leases (profile_id, pid, process_start_time, bridge_port, acquired_at, heartbeat_at) VALUES (?, ?, ?, NULL, ?, ?)",
            (prof["id"], dead_pid, 123456, now_ms, now_ms),
        )
        conn.commit()
    finally:
        conn.close()
    (isolated_data_root / "profiles" / prof["id"] / "profile.lock").write_text("stale", encoding="utf-8")

    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        assert int(cap["pid"]) != dead_pid
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_zombie_lease_reused_pid_mismatched_start_time_auto_reclaimed(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-110 (F029, E07): Stale lease referencing LIVE unrelated PID with mismatched process_start_time=1 is auto-reclaimed without killing it."""
    seed_active_kernel(cfm_session, tmp_path)
    prof = cfm_session.call("create_profile", {"name": "ZombieReusedPid"})["profile"]

    unrelated = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        now_ms = int(time.time() * 1000)
        conn = sqlite3.connect(str(isolated_data_root / "db" / "manager.db"))
        try:
            conn.execute(
                "INSERT INTO profile_leases (profile_id, pid, process_start_time, bridge_port, acquired_at, heartbeat_at) VALUES (?, ?, ?, NULL, ?, ?)",
                (prof["id"], unrelated.pid, 1, now_ms, now_ms),
            )
            conn.commit()
        finally:
            conn.close()

        cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
        try:
            assert int(cap["pid"]) != unrelated.pid
            assert pid_is_alive(unrelated.pid), "Engine must NEVER kill unrelated process whose PID was reused!"
        finally:
            cfm_session.call("stop_profile", {"id": prof["id"]})
    finally:
        unrelated.kill()
        unrelated.wait(timeout=5)


def test_kill_9_browser_process_self_heals_and_relaunches(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-111 (F029, F030, E07): External SIGKILL on fake Camoufox emits Crashed, frees lease, and allows immediate relaunch."""
    seed_active_kernel(cfm_session, tmp_path)
    prof = cfm_session.call("create_profile", {"name": "Kill9Heal"})["profile"]
    cap1 = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    os.kill(int(cap1["pid"]), signal.SIGKILL)

    cfm_session.wait_for_event(
        "onigiri://profile-status-changed",
        lambda p: p.get("profile_id") == prof["id"] and p.get("status") in ("crashed", "idle"),
        timeout=8.0,
    )
    cap2 = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        assert int(cap2["pid"]) != int(cap1["pid"])
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_browser_non_zero_crash_emits_crashed_stops_bridge_releases_lease(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T2-112 (F030, ProcessCrashed): Fake Camoufox exiting 42 emits Crashed with ProcessCrashed(profile_id, exit_code='42') & frees lease."""
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
        seed_active_kernel(sess, tmp_path)
        px = seed_proxy(sess, name="CrashPx", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        prof = sess.call("create_profile", {"name": "Crash42", "proxy_id": px["id"]})["profile"]
        cap = launch_and_capture(sess, isolated_data_root, prof["id"], control={"exit_code": 42, "exit_after_ms": 200})
        bridge_port = extract_bridge_port(cap, isolated_data_root / "db" / "manager.db", prof["id"])
        assert 1024 <= bridge_port <= 65535

        ev = sess.wait_for_event(
            "onigiri://profile-status-changed",
            lambda p: p.get("profile_id") == prof["id"] and p.get("status") == "crashed",
            timeout=8.0,
        )
        pl = ev["payload"]
        assert pl.get("exit_code") == 42
        assert pl["error"]["code"] == "PROCESS_CRASHED"
        assert pl["error"]["params"]["profile_id"] == prof["id"]
        assert pl["error"]["params"]["exit_code"] == "42"
        assert query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT COUNT(*) FROM profile_leases")[0][0] == 0

        def _bridge_closed() -> bool:
            try:
                with socket.create_connection(("127.0.0.1", bridge_port), timeout=0.5):
                    return False
            except ConnectionRefusedError:
                return True

        assert wait_until(_bridge_closed, timeout=5.0, msg=f"bridge port {bridge_port} closed after crash")


def test_process_spawn_failed_non_executable_kernel_binary(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-113 (F030, ProcessSpawnFailed): chmod 0644 on camoufox-bin returns ProcessSpawnFailed(reason) and cleans up lease."""
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43")
    bin_path = isolated_data_root / "kernels" / "camoufox-159.0-beta.43" / "camoufox-bin"
    os.chmod(bin_path, 0o644)
    prof = cfm_session.call("create_profile", {"name": "NonExec"})["profile"]
    cfm_session.call_expect_error(
        "launch_profile",
        "PROCESS_SPAWN_FAILED",
        {"id": prof["id"], "opts": {"force_ignore_warnings": True}},
        expected_param_keys=("reason",),
    )
    assert query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT COUNT(*) FROM profile_leases")[0][0] == 0


def test_process_spawn_failed_bad_shebang_interpreter(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-114 (F030, ProcessSpawnFailed): Bad #! interpreter returns ProcessSpawnFailed and cleans up lease."""
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43")
    bin_path = isolated_data_root / "kernels" / "camoufox-159.0-beta.43" / "camoufox-bin"
    bin_path.write_text("#!/nonexistent/interp_for_e2e\n", encoding="utf-8")
    os.chmod(bin_path, 0o755)
    prof = cfm_session.call("create_profile", {"name": "BadShebang"})["profile"]
    cfm_session.call_expect_error(
        "launch_profile",
        "PROCESS_SPAWN_FAILED",
        {"id": prof["id"], "opts": {"force_ignore_warnings": True}},
        expected_param_keys=("reason",),
    )
    assert query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT COUNT(*) FROM profile_leases")[0][0] == 0


def test_voices_objects_strictly_five_fields_never_bare_strings(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-115 (F024, F026): Emitted CAMOU_CONFIG.voices across Win/macOS/Linux presets are strictly 5-field objects."""
    seed_active_kernel(cfm_session, tmp_path)
    for os_name in ("windows", "macos", "linux"):
        preset = cfm_session.call("list_device_presets", {"target_os": os_name})[0]
        prof = cfm_session.call("create_profile", {"name": f"Voices-{os_name}", "target_os": os_name, "preset_id": preset["preset_id"]})["profile"]
        cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
        try:
            cfg = cap["camou_config"]["parsed"]
            voices = cfg.get("voices", [])
            assert isinstance(voices, list)
            if not voices:
                assert cfg.get("voices:blockIfNotDefined") is True
            for v in voices:
                assert isinstance(v, dict), f"Bare string voice leaks host voices: {v!r}"
                assert {"lang", "name", "voiceUri", "isDefault", "isLocalService"} <= set(v.keys())
        finally:
            cfm_session.call("stop_profile", {"id": prof["id"]})


def test_window_chrome_height_and_color_depth_never_violated_by_preset(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-116 (F024): Presets keep outerHeight-innerHeight>=86 while default CAMOU_CONFIG omits 5s window lock keys (preserving explicit overrides)."""
    seed_active_kernel(cfm_session, tmp_path)
    lock_keys = (
        "window.outerWidth",
        "window.outerHeight",
        "window.innerWidth",
        "window.innerHeight",
        "window.screenX",
        "window.screenY",
    )
    for os_name in ("windows", "macos", "linux"):
        preset = cfm_session.call("list_device_presets", {"target_os": os_name})[0]
        detail = cfm_session.call(
            "create_profile",
            {"name": f"Chrome-{os_name}", "target_os": os_name, "preset_id": preset["preset_id"]},
        )
        props = detail["fingerprint"]["hardware"]["properties"]
        assert (props["window.outerHeight"] - props["window.innerHeight"]) >= 86
        assert props["screen.colorDepth"] in (24, 30)

        prof = detail["profile"]
        cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
        try:
            cfg = cap["camou_config"]["parsed"]
            for key in lock_keys:
                assert key not in cfg, f"Default CAMOU_CONFIG must omit {key}"
            assert cfg["screen.colorDepth"] in (24, 30)
            assert "screen.width" in cfg and "screen.height" in cfg
            assert "window.devicePixelRatio" in cfg
        finally:
            cfm_session.call("stop_profile", {"id": prof["id"]})

    # Explicit custom_overrides window geometry keys remain forwarded verbatim.
    override_prof = cfm_session.call(
        "create_profile",
        {
            "name": "Chrome-Override",
            "target_os": "windows",
            "custom_overrides": {
                "window.outerWidth": 1280,
                "window.outerHeight": 720,
                "window.screenX": 40,
                "window.screenY": 20,
            },
        },
    )["profile"]
    cap_override = launch_and_capture(cfm_session, isolated_data_root, override_prof["id"])
    try:
        cfg_override = cap_override["camou_config"]["parsed"]
        assert cfg_override["window.outerWidth"] == 1280
        assert cfg_override["window.outerHeight"] == 720
        assert cfg_override["window.screenX"] == 40
        assert cfg_override["window.screenY"] == 20
        assert "window.innerWidth" not in cfg_override
        assert "window.innerHeight" not in cfg_override
    finally:
        cfm_session.call("stop_profile", {"id": override_prof["id"]})


def test_kernel_upgrade_does_not_affect_manually_pinned_profile_ua(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-117 (F019, F026, E06): Profile pinned to 158 retains Firefox/158.0 UA after global upgrade to 159."""
    seed_active_kernel(cfm_session, tmp_path, version="158.0.1-beta.41", set_active=True)
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43", set_active=False)
    prof = cfm_session.call("create_profile", {"name": "PinnedUa", "kernel_version": "158.0.1-beta.41"})["profile"]
    cfm_session.call("set_active_kernel", {"version": "159.0-beta.43"})
    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        assert "Firefox/158." in cap["camou_config"]["parsed"]["navigator.userAgent"]
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_startup_urls_special_query_params_passed_safely_no_shell_injection(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-118 (F030): Special shell metacharacters in startup_urls pass verbatim as a single argv element with zero shell exec."""
    seed_active_kernel(cfm_session, tmp_path)
    marker = tmp_path / "pwned_shell_inj"
    url = f"https://example.com/?a=1&b=2;touch%20{marker}"
    prof = cfm_session.call("create_profile", {"name": "SafeUrl", "startup_urls": [url]})["profile"]
    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        assert url in cap["argv"]
        assert not marker.exists()
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})

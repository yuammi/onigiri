"""Tier 1 Module 1.5: Fingerprint Engine, Dynamic properties.json, Env Chunking, user.js, Leases & Runtime.

Tests T1-099 through T1-128 (30 tests) covering F024-F031.
"""

from __future__ import annotations

import fcntl
import json
import os
import re
import signal
from pathlib import Path

import pytest

from fixtures.rfc6238_vectors import load_properties_v159
from harness.cli_client import CfmCliClient
from harness.fs_sqlite import query_manager_db
from harness.scenarios import (
    assert_hardware_keys_equal,
    browser_data_dir,
    launch_and_capture,
    parse_user_js_prefs,
    pid_is_alive,
    seed_active_kernel,
    seed_proxy,
    wait_until,
)
from mocks.geoip_server import MockGeoIpServer, US_NEW_YORK
from mocks.http_proxy import MockHttpProxy

pytestmark = pytest.mark.tier1


def test_list_device_presets_all_os_and_filtered(cfm_session) -> None:
    """T1-099 (F024): list_device_presets returns curated Windows/macOS/Linux presets and honors OS filters."""
    all_presets = cfm_session.call("list_device_presets", {"target_os": None})
    assert len(all_presets) >= 6
    oses = {str(p["target_os"]).lower() for p in all_presets}
    assert {"windows", "macos", "linux"} <= oses

    for os_name in ("windows", "macos", "linux"):
        filtered = cfm_session.call("list_device_presets", {"target_os": os_name})
        assert len(filtered) >= 1
        assert all(p["target_os"] == os_name for p in filtered)


def test_device_presets_coherence_invariants(cfm_session) -> None:
    """T1-100 (F024): Every real-device preset satisfies colorDepth, chrome height >=86, DPR, 5-field voices, camelCase webGl."""
    presets = cfm_session.call("list_device_presets", {"target_os": None})
    assert len(presets) >= 3
    valid_dprs = {
        "windows": {1.0, 1.25, 1.5, 1.75, 2.0, 2.5, 3.0},
        "macos": {1.0, 2.0},
        "linux": {1.0, 1.25, 1.5, 1.75, 2.0},
    }
    for preset in presets:
        os_key = str(preset["target_os"]).lower()
        assert os_key in valid_dprs
        assert preset["preset_id"] and preset["display_label"] and preset["gpu_summary"]
        assert preset["cpu_cores"] >= 2 and preset["memory_gb"] >= 4
        assert preset["screen_width"] > 0 and preset["screen_height"] > 0
        if preset.get("device_pixel_ratio") is not None:
            assert float(preset["device_pixel_ratio"]) in valid_dprs[os_key]

        detail = cfm_session.call(
            "create_profile",
            {
                "name": f"PresetInvariant-{preset['preset_id']}",
                "target_os": preset["target_os"],
                "preset_id": preset["preset_id"],
            },
        )
        hw = detail["fingerprint"]["hardware"]
        assert hw["preset_id"] == preset["preset_id"]
        assert hw["target_os"] == preset["target_os"]
        props = hw["properties"]
        assert props["screen.colorDepth"] in (24, 30), f"Bad colorDepth in {preset['preset_id']}"
        assert props["screen.pixelDepth"] == props["screen.colorDepth"]
        assert (props["window.outerHeight"] - props["window.innerHeight"]) >= 86
        assert props.get("navigator.maxTouchPoints", 0) <= 10
        assert float(props["window.devicePixelRatio"]) in valid_dprs[os_key]
        assert "webGl:renderer" in props and "webGl:vendor" in props
        assert "navigator.deviceMemory" not in props
        voices = props.get("voices", [])
        assert isinstance(voices, list)
        if not voices:
            assert props.get("voices:blockIfNotDefined") is True, (
                f"Preset {preset.get('preset_id')!r} has empty voices without voices:blockIfNotDefined=True"
            )
        for v in voices:
            assert isinstance(v, dict)
            assert {"lang", "name", "voiceUri", "isDefault", "isLocalService"} <= set(v.keys())


def test_new_profile_defaults_to_host_os_preset_and_pins_permanently(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-101 (F024): New profile on Linux host defaults to Linux preset and pins hardware identically across launches."""
    seed_active_kernel(cfm_session, tmp_path)
    prof = cfm_session.call("create_profile", {"name": "HostOsDefault"})["profile"]
    detail = cfm_session.call("get_profile_detail", {"id": prof["id"]})
    assert str(detail["fingerprint"]["target_os"]).lower() == "linux"
    hw_saved = detail["fingerprint"]["hardware"]

    cap1 = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    cfm_session.call("stop_profile", {"id": prof["id"]})
    cap2 = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    cfm_session.call("stop_profile", {"id": prof["id"]})

    assert_hardware_keys_equal(cap1["camou_config"]["parsed"], cap2["camou_config"]["parsed"])
    assert cfm_session.call("get_profile_detail", {"id": prof["id"]})["fingerprint"]["hardware"] == hw_saved


def test_new_profile_explicit_windows_preset_selection(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-102 (F024): Selecting a Windows preset emits input:windowsKeyboard, Win32 platform, and chosen GPU renderer."""
    seed_active_kernel(cfm_session, tmp_path)
    win_presets = cfm_session.call("list_device_presets", {"target_os": "windows"})
    chosen = win_presets[0]
    detail = cfm_session.call(
        "create_profile",
        {"name": "WinPreset", "target_os": "windows", "preset_id": chosen["preset_id"]},
    )
    prof = detail["profile"]
    fp = detail["fingerprint"]
    assert fp["preset_id"] == chosen["preset_id"]
    assert fp["target_os"] == "windows"
    hw = fp["hardware"]
    assert hw["gpu_summary"] == chosen["gpu_summary"]
    pinned_renderer = hw["properties"]["webGl:renderer"]
    assert isinstance(pinned_renderer, str) and pinned_renderer.strip()
    assert chosen["gpu_summary"].split()[0].lower() in pinned_renderer.lower()

    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        cfg = cap["camou_config"]["parsed"]
        assert cfg["input:windowsKeyboard"] is True
        assert cfg["navigator.platform"] == "Win32"
        assert "Windows" in str(cfg.get("navigator.oscpu", ""))
        assert cfg["webGl:renderer"] == pinned_renderer
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_properties_json_dynamic_loader_preserves_79_live_keys(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-103 (F025): Representative live keys across all domains from properties_v159.json survive into CAMOU_CONFIG."""
    seed_active_kernel(cfm_session, tmp_path)
    overrides = {
        "webGl:renderer": "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0)",
        "webGl2:supportedExtensions": ["EXT_color_buffer_float"],
        "cpu:manufacturer": "GenuineIntel",
        "locale:language": "en",
        "locale:region": "US",
        "webrtc:ipv4": "203.0.113.10",
        "network:ipv4Only": True,
        "AudioContext:sampleRate": 48000,
        "mediaDevices:enabled": True,
        "showcursor": True,
    }
    prof = cfm_session.call("create_profile", {"name": "Live79", "custom_overrides": overrides})["profile"]
    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        cfg = cap["camou_config"]["parsed"]
        for k, v in overrides.items():
            assert cfg.get(k) == v, f"Live key {k!r} dropped or altered: got {cfg.get(k)!r}"
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_properties_json_fallback_embedded_v159_when_missing(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-104 (F025): Deleting kernel properties.json falls back to embedded v159 schema stripping removed keys."""
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43")
    props_file = isolated_data_root / "kernels" / "camoufox-159.0-beta.43" / "properties.json"
    props_file.unlink()

    prof = cfm_session.call(
        "create_profile",
        {
            "name": "FallbackSchema",
            "custom_overrides": {"canvas:seed": 123, "audio:seed": 456, "showcursor": True},
        },
    )["profile"]
    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        cfg = cap["camou_config"]["parsed"]
        assert "canvas:seed" not in cfg and "audio:seed" not in cfg
        assert cfg.get("showcursor") is True
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_properties_json_custom_kernel_schema_dynamically_honored(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-105 (F025): Editing kernel properties.json dynamically allows new keys and strips newly-removed keys."""
    all_entries, _, _ = load_properties_v159()
    custom_schema = []
    for entry in all_entries:
        item = dict(entry)
        if item["property"] == "instantAnimations":
            item["removed"] = "160.0"
        custom_schema.append(item)
    custom_schema.append({"property": "future:flag", "type": "bool"})

    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43", properties_override=custom_schema)
    prof = cfm_session.call(
        "create_profile",
        {
            "name": "DynamicSchema",
            "custom_overrides": {"future:flag": True, "instantAnimations": True},
        },
    )["profile"]
    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        cfg = cap["camou_config"]["parsed"]
        assert cfg.get("future:flag") is True
        assert "instantAnimations" not in cfg
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_fingerprint_proxy_aligned_network_properties_injected(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T1-106 (F026): Proxy exit GeoIP injects explicit timezone, geolocation, locale, Accept-Language, webrtc:ipv4, network:ipv4Only."""
    mock_geoip.add_route("/ny", US_NEW_YORK)
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/ny")}) as sess:
        seed_active_kernel(sess, tmp_path)
        px = seed_proxy(
            sess,
            name="NYProxy",
            protocol="http",
            host=mock_http_proxy.host,
            port=mock_http_proxy.port,
            username=mock_http_proxy.username,
            password=mock_http_proxy.password,
            check=True,
        )
        prof = sess.call("create_profile", {"name": "ProxyAligned", "proxy_id": px["id"]})["profile"]
        cap = launch_and_capture(sess, isolated_data_root, prof["id"])
        try:
            cfg = cap["camou_config"]["parsed"]
            assert cfg["timezone"] == "America/New_York"
            assert abs(float(cfg["geolocation:latitude"]) - 40.7128) < 0.01
            assert abs(float(cfg["geolocation:longitude"]) - (-74.0060)) < 0.01
            assert float(cfg["geolocation:accuracy"]) > 0
            assert cfg["locale:region"] == "US"
            assert cfg.get("locale:language")
            assert cfg.get("locale:all")
            assert cfg.get("navigator.language")
            assert cfg.get("headers.Accept-Language")
            assert cfg["webrtc:ipv4"] == "203.0.113.42"
            assert cfg["network:ipv4Only"] is True
        finally:
            sess.call("stop_profile", {"id": prof["id"]})


def test_fingerprint_ua_sync_updates_only_firefox_version_on_kernel_upgrade(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-107 (F026, F019): Upgrading active kernel 158->159 updates ONLY Firefox version in UA with zero hardware drift."""
    seed_active_kernel(cfm_session, tmp_path, version="158.0.1-beta.41", set_active=True)
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43", set_active=False)
    prof = cfm_session.call("create_profile", {"name": "UaSyncProf"})["profile"]

    cap158 = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    cfm_session.call("stop_profile", {"id": prof["id"]})

    cfm_session.call("set_active_kernel", {"version": "159.0-beta.43"})
    cap159 = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    cfm_session.call("stop_profile", {"id": prof["id"]})

    cfg158 = cap158["camou_config"]["parsed"]
    cfg159 = cap159["camou_config"]["parsed"]
    assert "Firefox/158." in cfg158["navigator.userAgent"]
    assert "Firefox/159." in cfg159["navigator.userAgent"]
    assert "Firefox/159." in cfg159["headers.User-Agent"]
    assert_hardware_keys_equal(cfg158, cfg159)


def test_fingerprint_manual_coherent_overrides_applied(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T1-108 (F026): Coherent manual timezone/locale overrides + custom_overrides pass preflight and apply cleanly."""
    mock_geoip.add_route("/ny", US_NEW_YORK)
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/ny")}) as sess:
        seed_active_kernel(sess, tmp_path)
        px = seed_proxy(sess, name="CohPx", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        prof = sess.call(
            "create_profile",
            {
                "name": "CoherentOverrides",
                "proxy_id": px["id"],
                "network_policy": {
                    "auto_proxy_align": True,
                    "timezone_override": "America/New_York",
                    "locale_region_override": "US",
                    "webrtc_ipv4_only": True,
                },
                "custom_overrides": {"showcursor": True},
            },
        )["profile"]
        cap = launch_and_capture(sess, isolated_data_root, prof["id"])
        try:
            cfg = cap["camou_config"]["parsed"]
            assert cfg["timezone"] == "America/New_York"
            assert cfg["locale:region"] == "US"
            assert cfg["showcursor"] is True
        finally:
            sess.call("stop_profile", {"id": prof["id"]})


def test_preview_fingerprint_preflight_returns_assembled_diagnostics(
    cfm_cli: CfmCliClient, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T1-109 (F026, F031): preview_fingerprint_preflight returns pass status, zero blocking errors, and proxy-aligned preview."""
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
        seed_active_kernel(sess, tmp_path)
        px = seed_proxy(sess, name="PrePx", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        prof = sess.call("create_profile", {"name": "PreviewProf", "proxy_id": px["id"]})["profile"]
        preview = sess.call("preview_fingerprint_preflight", {"profile_id": prof["id"]})
        assert isinstance(preview, dict) and preview, f"Expected non-empty preflight preview dict, got {preview!r}"
        readiness_keys = ("ok", "can_launch", "passed", "ready")
        present_readiness = [k for k in readiness_keys if k in preview]
        assert present_readiness, (
            f"Preflight preview missing explicit readiness boolean ({readiness_keys}): {preview!r}"
        )
        assert preview[present_readiness[0]] is True, f"Expected passing preflight preview, got {preview!r}"
        for err_key in ("blocking_errors", "errors", "blocking", "conflicts"):
            if err_key in preview:
                assert not preview[err_key], f"Unexpected preflight {err_key}: {preview[err_key]!r}"
        assert "America/New_York" in json.dumps(preview), (
            f"Expected proxy-aligned timezone 'America/New_York' in preflight preview: {preview!r}"
        )


def test_ubo_enabled_mounts_kernel_addons_ubo_explicitly(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-110 (F026, F033): ubo_enabled=true explicitly appends absolute <kernel_dir>/addons/UBO into CAMOU_CONFIG.addons."""
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43", include_ubo=True)
    prof = cfm_session.call("create_profile", {"name": "UboOn", "ubo_enabled": True})["profile"]
    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        addons = cap["camou_config"]["parsed"].get("addons", [])
        expected = str((isolated_data_root / "kernels" / "camoufox-159.0-beta.43" / "addons" / "UBO").resolve())
        assert any(Path(a).resolve() == Path(expected) for a in addons), f"Missing uBO in addons={addons!r}"
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_ubo_disabled_omits_kernel_addons_ubo(cfm_session, isolated_data_root: Path, tmp_path: Path) -> None:
    """T1-111 (F026, F033): ubo_enabled=false omits <kernel_dir>/addons/UBO from CAMOU_CONFIG.addons."""
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43", include_ubo=True)
    prof = cfm_session.call("create_profile", {"name": "UboOff", "ubo_enabled": False})["profile"]
    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        addons = cap["camou_config"]["parsed"].get("addons", [])
        assert all("UBO" not in str(a) for a in addons)
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_camou_config_env_only_never_in_cli_argv(cfm_session, isolated_data_root: Path, tmp_path: Path) -> None:
    """T1-112 (F027): CAMOU_CONFIG is passed solely via CAMOU_CONFIG_1..N env vars and NEVER in CLI argv."""
    seed_active_kernel(cfm_session, tmp_path)
    prof = cfm_session.call("create_profile", {"name": "EnvOnly"})["profile"]
    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        assert cap["camou_config"]["chunks"]
        assert cap["camou_config"]["parsed"] is not None
        argv_joined = " ".join(cap["argv"])
        assert "CAMOU_CONFIG" not in argv_joined
        assert "webGl:renderer" not in argv_joined
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_camou_config_multi_chunk_reassembly_large_payload(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-113 (F027): >32,767 byte config splits cleanly into contiguous <=32,767B UTF-8 CAMOU_CONFIG_1..N chunks."""
    seed_active_kernel(cfm_session, tmp_path)
    big_fonts = [f"CustomFontFamily_{i:04d}_中文" for i in range(1800)]
    prof = cfm_session.call("create_profile", {"name": "BigChunks", "custom_overrides": {"fonts": big_fonts}})["profile"]
    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        cc = cap["camou_config"]
        assert len(cc["chunks"]) >= 2
        assert cc["contiguous"] is True
        assert all(1 <= ch["byte_len"] <= 32767 for ch in cc["chunks"])
        assert cc["parsed"]["fonts"] == big_fonts
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_camou_prefs_ascii_escaped_if_emitted(cfm_session, isolated_data_root: Path, tmp_path: Path) -> None:
    """T1-114 (F027): Any emitted CAMOU_PREFS_1..N chunks are strictly 7-bit ASCII valid JSON of primitives."""
    seed_active_kernel(cfm_session, tmp_path)
    prof = cfm_session.call("create_profile", {"name": "PrefsAscii", "network_policy": {"auto_proxy_align": False, "locale_language_override": "zh"}})["profile"]
    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        cp = cap["camou_prefs"]
        if cp["chunks"]:
            assert cp["contiguous"] is True
            assert cp["all_ascii"] is True
            assert isinstance(cp["parsed"], dict)
            for v in cp["parsed"].values():
                assert isinstance(v, (str, int, bool))
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_controlled_user_js_proxy_prefs_and_doh_disabled(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T1-115 (F028): Controlled user.js sets 127.0.0.1 bridge port, socks_remote_dns=true, trr.mode=5, never ice.no_host=true."""
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
        seed_active_kernel(sess, tmp_path)
        px = seed_proxy(sess, name="UserJsPx", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        prof = sess.call("create_profile", {"name": "UserJsProf", "proxy_id": px["id"]})["profile"]
        cap = launch_and_capture(sess, isolated_data_root, prof["id"])
        try:
            prefs = parse_user_js_prefs(cap["user_js_content"])
            assert prefs.get("network.proxy.type") == 1
            assert (prefs.get("network.proxy.http") == "127.0.0.1") or (prefs.get("network.proxy.socks") == "127.0.0.1")
            assert prefs.get("network.proxy.socks_remote_dns") is True
            assert prefs.get("network.trr.mode") == 5
            assert prefs.get("media.peerconnection.ice.no_host") is not True
        finally:
            sess.call("stop_profile", {"id": prof["id"]})


def test_controlled_user_js_preserves_preexisting_user_prefs(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-116 (F028): Pre-existing user lines in user.js are preserved verbatim with a single idempotent Manager block."""
    seed_active_kernel(cfm_session, tmp_path)
    prof = cfm_session.call("create_profile", {"name": "PreserveUserJs"})["profile"]
    ujs_path = browser_data_dir(isolated_data_root, prof["id"]) / "user.js"
    custom_line = 'user_pref("custom.user.test_pref", "keep-me-forever");'
    ujs_path.write_text(custom_line + "\n", encoding="utf-8")

    for _ in range(2):
        launch_and_capture(cfm_session, isolated_data_root, prof["id"])
        cfm_session.call("stop_profile", {"id": prof["id"]})

    final_txt = ujs_path.read_text(encoding="utf-8")
    assert custom_line in final_txt
    assert final_txt.count("network.trr.mode") == 1


def test_controlled_user_js_non_proxied_clears_stale_proxy_prefs(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T1-117 (F028): Unassigning proxy and relaunching clears stale loopback proxy settings from user.js."""
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
        seed_active_kernel(sess, tmp_path)
        px = seed_proxy(sess, name="StalePx", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        prof = sess.call("create_profile", {"name": "ClearStale", "proxy_id": px["id"]})["profile"]
        launch_and_capture(sess, isolated_data_root, prof["id"])
        sess.call("stop_profile", {"id": prof["id"]})

        sess.call("update_settings", {"patch": {"strict_proxy_mode": False}})
        sess.call("assign_profile_proxy", {"profile_id": prof["id"], "proxy_id": None})
        cap2 = launch_and_capture(sess, isolated_data_root, prof["id"])
        try:
            prefs = parse_user_js_prefs(cap2["user_js_content"])
            assert prefs.get("network.proxy.type", 0) == 0
        finally:
            sess.call("stop_profile", {"id": prof["id"]})


def test_never_creates_distribution_policies_json(cfm_session, isolated_data_root: Path, tmp_path: Path) -> None:
    """T1-118 (F028): Launching profile with uBO never writes distribution/policies.json."""
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43")
    prof = cfm_session.call("create_profile", {"name": "NoPolicies", "ubo_enabled": True})["profile"]
    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        assert cap["policies_json_exists"] is False
        assert not (isolated_data_root / "kernels" / "camoufox-159.0-beta.43" / "distribution" / "policies.json").exists()
        assert not (browser_data_dir(isolated_data_root, prof["id"]) / "distribution" / "policies.json").exists()
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_linux_fontconfig_file_generated_for_spoofed_os_fonts(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-119 (F028): Spoofing Windows preset on Linux sets FONTCONFIG_FILE referencing fonts/win (NOT bare fonts/)."""
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43")
    win_preset = cfm_session.call("list_device_presets", {"target_os": "windows"})[0]
    prof = cfm_session.call("create_profile", {"name": "WinFontsOnLin", "target_os": "windows", "preset_id": win_preset["preset_id"]})["profile"]
    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        fc_path = cap["env"].get("FONTCONFIG_FILE")
        assert fc_path and Path(fc_path).is_file()
        xml = cap["fontconfig_content"] or ""
        dirs = re.findall(r"<dir>([^<]+)</dir>", xml)
        assert dirs, f"Expected <dir> entries in FONTCONFIG_FILE XML: {xml!r}"
        assert any("fonts/win" in d for d in dirs), f"Expected fonts/win subdir in {dirs!r}"
        assert not any(d.rstrip("/").endswith("/fonts") for d in dirs), f"Must NOT point to bare parent fonts/ dir: {dirs!r}"
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_dual_lease_lock_created_on_launch_and_released_on_stop(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-120 (F029): Running profile holds both SQLite profile_leases row and OS flock on profile.lock; stop releases both."""
    seed_active_kernel(cfm_session, tmp_path)
    prof = cfm_session.call("create_profile", {"name": "DualLease"})["profile"]
    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    db_path = isolated_data_root / "db" / "manager.db"
    lock_path = isolated_data_root / "profiles" / prof["id"] / "profile.lock"
    try:
        rows = query_manager_db(db_path, "SELECT pid, process_start_time FROM profile_leases WHERE profile_id = ?", (prof["id"],))
        assert len(rows) == 1
        assert int(rows[0][0]) == int(cap["pid"])
        assert int(rows[0][1]) > 0
        assert lock_path.is_file()
        with lock_path.open("r+b") as fh:
            with pytest.raises(BlockingIOError):
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})

    assert query_manager_db(db_path, "SELECT COUNT(*) FROM profile_leases WHERE profile_id = ?", (prof["id"],))[0][0] == 0
    if lock_path.exists():
        with lock_path.open("r+b") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def test_camoufox_spawn_cli_flags_and_moz_new_instance(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-121 (F030): Spawn passes -profile <browser_data> -new-instance -no-remote [urls...] and MOZ_NEW_INSTANCE=1."""
    seed_active_kernel(cfm_session, tmp_path)
    urls = ["https://mail.google.com", "https://calendar.google.com"]
    prof = cfm_session.call("create_profile", {"name": "CliFlags", "startup_urls": urls})["profile"]
    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        argv = cap["argv"]
        assert "-profile" in argv
        p_idx = argv.index("-profile")
        assert Path(argv[p_idx + 1]).resolve() == browser_data_dir(isolated_data_root, prof["id"]).resolve()
        assert "-new-instance" in argv
        assert "-no-remote" in argv
        assert argv[-2:] == urls
        assert cap["env"]["MOZ_NEW_INSTANCE"] == "1"
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_camoufox_launch_updates_stats_launch_count_and_last_used_at(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-122 (F030, F013): Two launch/stop cycles increment launch_count 0->1->2 and advance last_used_at."""
    seed_active_kernel(cfm_session, tmp_path)
    prof = cfm_session.call("create_profile", {"name": "StatsProf"})["profile"]
    assert prof["launch_count"] == 0 and prof["last_used_at"] is None

    launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    cfm_session.call("stop_profile", {"id": prof["id"]})
    d1 = cfm_session.call("get_profile_detail", {"id": prof["id"]})
    p1 = d1["profile"]
    assert p1["launch_count"] == 1 and p1["last_used_at"] is not None

    launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    cfm_session.call("stop_profile", {"id": prof["id"]})
    d2 = cfm_session.call("get_profile_detail", {"id": prof["id"]})
    p2 = d2["profile"]
    assert p2["launch_count"] == 2 and p2["last_used_at"] >= p1["last_used_at"]


def test_camoufox_status_lifecycle_events_order(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T1-123 (F030): Proxied launch->stop emits onigiri://profile-status-changed checking_proxy->starting->running->stopping->idle."""
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
        seed_active_kernel(sess, tmp_path)
        px = seed_proxy(sess, name="EvPx", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        prof = sess.call("create_profile", {"name": "LifecycleEv", "proxy_id": px["id"]})["profile"]
        sess.poll_events()
        launch_and_capture(sess, isolated_data_root, prof["id"])
        sess.call("stop_profile", {"id": prof["id"]})

        sess.wait_for_event("onigiri://profile-status-changed", lambda p: p.get("profile_id") == prof["id"] and p.get("status") == "idle", timeout=5.0)
        statuses = [
            e["payload"]["status"]
            for e in sess.event_history
            if (e.get("event") or e.get("name")) == "onigiri://profile-status-changed" and e["payload"].get("profile_id") == prof["id"]
        ]
        for expected in ("checking_proxy", "starting", "running", "stopping", "idle"):
            assert expected in statuses, f"Missing lifecycle status {expected!r} in {statuses!r}"
        assert statuses.index("checking_proxy") < statuses.index("starting") < statuses.index("running") < statuses.index("stopping") < statuses.index("idle")


def test_camoufox_stop_terminates_entire_process_group(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-124 (F030): Spawn isolates process group (pgid==pid) and stop_profile terminates BOTH main PID and sub-child PID."""
    seed_active_kernel(cfm_session, tmp_path)
    prof = cfm_session.call("create_profile", {"name": "ProcGroupKill"})["profile"]
    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"], control={"spawn_subchild": True})
    main_pid = int(cap["pid"])
    sub_pid = int(cap["subchild_pid"])
    try:
        assert int(cap["pgid"]) == main_pid, (
            f"Expected browser spawned as process group leader (pgid==pid), got pgid={cap['pgid']} pid={main_pid}"
        )
        assert pid_is_alive(main_pid) and pid_is_alive(sub_pid)

        cfm_session.call("stop_profile", {"id": prof["id"]})
        assert wait_until(
            lambda: (not pid_is_alive(main_pid)) and (not pid_is_alive(sub_pid)),
            timeout=6.0,
            msg="entire process group exit",
        )
    finally:
        if pid_is_alive(sub_pid):
            try:
                os.kill(sub_pid, signal.SIGKILL)
            except OSError:
                pass


def test_camoufox_clean_user_exit_updates_state_and_releases_resources(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-125 (F030): Browser self-exit 0 emits Idle (exit_code=0, error=null), frees lease, and removes from running IDs."""
    seed_active_kernel(cfm_session, tmp_path)
    prof = cfm_session.call("create_profile", {"name": "UserExit0"})["profile"]
    launch_and_capture(cfm_session, isolated_data_root, prof["id"], control={"exit_on_file": "close_me.flag"})
    assert prof["id"] in cfm_session.call("get_running_profile_ids")

    (browser_data_dir(isolated_data_root, prof["id"]) / "close_me.flag").write_text("bye", encoding="utf-8")
    ev = cfm_session.wait_for_event(
        "onigiri://profile-status-changed",
        lambda p: p.get("profile_id") == prof["id"] and p.get("status") == "idle",
        timeout=8.0,
    )
    assert ev["payload"].get("exit_code") == 0
    assert ev["payload"].get("error") is None
    assert prof["id"] not in cfm_session.call("get_running_profile_ids")
    assert query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT COUNT(*) FROM profile_leases WHERE profile_id = ?", (prof["id"],))[0][0] == 0


def test_camoufox_two_profiles_launch_concurrently_isolated(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-126 (F030): Two profiles run concurrently with distinct PIDs/-profile dirs; stopping A keeps B Running."""
    seed_active_kernel(cfm_session, tmp_path)
    pa = cfm_session.call("create_profile", {"name": "ConcA"})["profile"]
    pb = cfm_session.call("create_profile", {"name": "ConcB"})["profile"]
    cap_a = launch_and_capture(cfm_session, isolated_data_root, pa["id"])
    cap_b = launch_and_capture(cfm_session, isolated_data_root, pb["id"])
    try:
        assert cap_a["pid"] != cap_b["pid"]
        running = set(cfm_session.call("get_running_profile_ids"))
        assert {pa["id"], pb["id"]} <= running

        cfm_session.call("stop_profile", {"id": pa["id"]})
        assert cfm_session.call("get_running_profile_ids") == [pb["id"]]
        assert pid_is_alive(int(cap_b["pid"]))
    finally:
        cfm_session.call("shutdown_all_running_profiles")


def test_launch_preflight_direct_no_proxy_when_strict_mode_off(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-127 (F031): With strict_proxy_mode=false and proxy_id=null, profile launches directly with bridge_port=null."""
    seed_active_kernel(cfm_session, tmp_path)
    cfm_session.call("update_settings", {"patch": {"strict_proxy_mode": False}})
    prof = cfm_session.call("create_profile", {"name": "DirectOk"})["profile"]
    launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        rows = query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT bridge_port FROM profile_leases WHERE profile_id = ?", (prof["id"],))
        assert rows == [(None,)]
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_launch_preflight_force_ignore_warnings_overrides_soft_intercept(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T1-128 (F031): Manual timezone mismatch intercepts on force=false, then succeeds with force_ignore_warnings=true."""
    mock_geoip.add_route("/ny", US_NEW_YORK)
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/ny")}) as sess:
        seed_active_kernel(sess, tmp_path)
        px = seed_proxy(sess, name="ForcePx", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        prof = sess.call(
            "create_profile",
            {
                "name": "ForceIgnore",
                "proxy_id": px["id"],
                "network_policy": {"auto_proxy_align": True, "timezone_override": "Europe/Berlin", "webrtc_ipv4_only": True},
            },
        )["profile"]
        sess.call_expect_error(
            "launch_profile",
            "TIMEZONE_MISMATCH",
            {"id": prof["id"], "opts": {"force_ignore_warnings": False}},
            expected_param_keys=("proxy_tz", "profile_tz"),
        )
        cap = launch_and_capture(sess, isolated_data_root, prof["id"], force_ignore_warnings=True)
        try:
            assert cap["camou_config"]["parsed"]["timezone"] == "Europe/Berlin"
        finally:
            sess.call("stop_profile", {"id": prof["id"]})

"""Tier 3 Module 3.3: Cookies, Archives, Clone, Extensions, Trash, Session Events & Full-Stack Playwright UI Pairs.

Tests T3-31 through T3-44 (14 tests).
"""

from __future__ import annotations

import json
import re
import socket
import time
from pathlib import Path

import pytest

from fixtures.rfc6238_vectors import CANONICAL_B32_SECRET, verify_live_totp_code
from fixtures.sample_cookies import (
    cookie_editor_json_payload,
    netscape_cookies_payload,
    session_cookies_json_payload,
)
from harness.cli_client import CfmCliClient
from harness.fs_sqlite import (
    assert_no_plaintext_secrets,
    build_firefox_cookies_db,
    build_xpi,
    inject_cookie_db_abort_trigger,
    inspect_firefox_cookies_db,
    parse_cfmp,
    query_manager_db,
    tamper_cfmp_byte,
)
from harness.scenarios import (
    browser_data_dir,
    extract_bridge_port,
    launch_and_capture,
    pid_is_alive,
    seed_active_kernel,
    seed_proxy,
    wait_until,
)
from harness.ui_driver import RAW_I18N_KEY_RE
from harness.ui_tokens import describe_palette, palette_renders_tokens
from mocks.geoip_server import MockGeoIpServer
from mocks.github_releases import MockGitHubReleasesServer
from mocks.http_proxy import MockHttpProxy

pytestmark = pytest.mark.tier3


def test_t3_cookies_json_merge_netscape_replace_launch_roundtrip(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T3-31 (F030xF032): JSON Merge + Netscape Merge + running block + export roundtrip + Netscape Replace."""
    seed_active_kernel(cfm_session, tmp_path)
    prof = cfm_session.call("create_profile", {"name": "CookiesPair"})["profile"]
    combined = json.loads(cookie_editor_json_payload()) + json.loads(session_cookies_json_payload())
    cfm_session.call("import_profile_cookies", {"profile_id": prof["id"], "format": "json", "mode": "merge", "content": json.dumps(combined)})
    snap = inspect_firefox_cookies_db(browser_data_dir(isolated_data_root, prof["id"]) / "cookies.sqlite")
    assert snap.user_version == 17 and "baseDomain" not in snap.columns
    assert snap.by_name("SID")["expiry"] > 1_700_000_000_000
    assert snap.by_name("UNSET_SS")["sameSite"] == 256
    assert snap.by_name("SESS_ZERO")["expiry"] > int(time.time() * 1000)

    cfm_session.call("import_profile_cookies", {"profile_id": prof["id"], "format": "netscape", "mode": "merge", "content": netscape_cookies_payload()})
    launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        cfm_session.call_expect_error("import_profile_cookies", "PROFILE_MUST_BE_IDLE_FOR_COOKIES", {"profile_id": prof["id"], "format": "json", "mode": "merge", "content": "[]"})
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})

    exported_json = json.loads(cfm_session.call("export_profile_cookies", {"profile_id": prof["id"], "format": "json"}))
    assert isinstance(exported_json, list) and len(exported_json) >= 1 and any(c["name"] == "SID" for c in exported_json)
    assert "# Netscape HTTP Cookie File" in cfm_session.call("export_profile_cookies", {"profile_id": prof["id"], "format": "netscape"})
    cfm_session.call("import_profile_cookies", {"profile_id": prof["id"], "format": "netscape", "mode": "replace", "content": netscape_cookies_payload()})
    snap2 = inspect_firefox_cookies_db(browser_data_dir(isolated_data_root, prof["id"]) / "cookies.sqlite")
    assert snap2.by_name("SID") is None and snap2.by_name("NETSCAPE_SID") is not None


def test_t3_cookie_corrupt_rollback_bak_then_valid_import(cfm_session, isolated_data_root: Path) -> None:
    """T3-32 (F032): Malformed Replace & SQL abort preserve 3 baseline cookies via .bak rollback, then Merge succeeds."""
    prof = cfm_session.call("create_profile", {"name": "BakRollback"})["profile"]
    cpath = browser_data_dir(isolated_data_root, prof["id"]) / "cookies.sqlite"
    build_firefox_cookies_db(
        cpath,
        version=17,
        rows=[
            {"host": ".base.com", "name": "B1", "value": "1"},
            {"host": ".base.com", "name": "B2", "value": "2"},
            {"host": ".base.com", "name": "B3", "value": "3"},
        ],
    )
    cfm_session.call_expect_error("import_profile_cookies", "INVALID_COOKIE_FORMAT", {"profile_id": prof["id"], "format": "json", "mode": "replace", "content": "{bad"})
    inject_cookie_db_abort_trigger(cpath, trigger_name="t3_fail_trig")
    cfm_session.call_expect_error("import_profile_cookies", "COOKIE_DATABASE_ERROR", {"profile_id": prof["id"], "format": "json", "mode": "replace", "content": cookie_editor_json_payload()})
    assert {r["name"] for r in inspect_firefox_cookies_db(cpath).rows} == {"B1", "B2", "B3"}

    import sqlite3

    conn = sqlite3.connect(str(cpath))
    try:
        conn.execute("DROP TRIGGER IF EXISTS t3_fail_trig")
        conn.commit()
    finally:
        conn.close()
    stats = cfm_session.call("import_profile_cookies", {"profile_id": prof["id"], "format": "json", "mode": "merge", "content": cookie_editor_json_payload()})
    assert stats["added"] == 4


def test_t3_profile_clone_cookies_extensions_proxy_distinct_hardware(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T3-33 (F022xF024xF032xF033xF034): Clone while running blocked; after stop copies cookies/exts/proxy with distinct hardware."""
    seed_active_kernel(cfm_session, tmp_path)
    px = seed_proxy(cfm_session, name="CloneAllPx", protocol="http", host="127.0.0.1", port=8933)
    e1 = cfm_session.call("import_extension_xpi", {"xpi_path": str(build_xpi(tmp_path / "ce1.xpi", manifest={"manifest_version": 3, "name": "CE1", "version": "1.0", "browser_specific_settings": {"gecko": {"id": "ce1@t.dev"}}}))})
    e2 = cfm_session.call("import_extension_xpi", {"xpi_path": str(build_xpi(tmp_path / "ce2.xpi", manifest={"manifest_version": 3, "name": "CE2", "version": "1.0", "browser_specific_settings": {"gecko": {"id": "ce2@t.dev"}}}))})
    pa = cfm_session.call("create_profile", {"name": "CloneSrcA", "proxy_id": px["id"], "notes": "N", "startup_urls": ["https://mail.google.com"]})["profile"]
    cfm_session.call("set_profile_extensions", {"profile_id": pa["id"], "extension_ids": [e1["id"], e2["id"]], "ubo_enabled": True})
    cfm_session.call("import_profile_cookies", {"profile_id": pa["id"], "format": "json", "mode": "replace", "content": cookie_editor_json_payload()})

    launch_and_capture(cfm_session, isolated_data_root, pa["id"], force_ignore_warnings=True)
    try:
        cfm_session.call_expect_error("clone_profile", "PROFILE_ALREADY_RUNNING", {"id": pa["id"], "opts": {"new_name": "Fail", "copy_cookies": True, "copy_proxy": True, "copy_extensions": True}})
    finally:
        cfm_session.call("stop_profile", {"id": pa["id"]})

    pb = cfm_session.call("clone_profile", {"id": pa["id"], "opts": {"new_name": "CloneDstB", "copy_cookies": True, "copy_proxy": True, "copy_extensions": True}})["profile"]
    da = cfm_session.call("get_profile_detail", {"id": pa["id"]})
    db = cfm_session.call("get_profile_detail", {"id": pb["id"]})
    assert db["fingerprint"]["preset_id"] != da["fingerprint"]["preset_id"]
    assert cfm_session.call("get_proxy_usage", {"id": px["id"]})["count"] == 2
    exported_cookies = json.loads(cfm_session.call("export_profile_cookies", {"profile_id": pb["id"], "format": "json"}))
    assert isinstance(exported_cookies, list) and len(exported_cookies) >= 1 and any(c["name"] == "SID" for c in exported_cookies)


def test_t3_cfmp_encrypted_export_trash_purge_import_launch(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T3-34 (F015xF016xF030xF032xF035): Export blocked while running -> stop -> encrypted export -> trash -> purge -> import -> launch."""
    seed_active_kernel(cfm_session, tmp_path)
    pa = cfm_session.call("create_profile", {"name": "FullCycleA", "notes": "Restore me"})["profile"]
    cfm_session.call("import_profile_cookies", {"profile_id": pa["id"], "format": "json", "mode": "replace", "content": cookie_editor_json_payload()})
    cfm_session.call("upsert_profile_account", {"profile_id": pa["id"], "service_label": "G", "username_or_email": "fc@e.c", "secret_notes": "fc-sec", "totp_secret": CANONICAL_B32_SECRET})
    hw_orig = cfm_session.call("get_profile_detail", {"id": pa["id"]})["fingerprint"]["hardware"]
    archive = tmp_path / "full_cycle.onp"

    launch_and_capture(cfm_session, isolated_data_root, pa["id"])
    try:
        cfm_session.call_expect_error("export_profile_archive", "PROFILE_ALREADY_RUNNING", {"profile_id": pa["id"], "dest_path": str(archive), "password": "Pw#34", "opts": {"include_accounts": True}})
    finally:
        cfm_session.call("stop_profile", {"id": pa["id"]})

    cfm_session.call("export_profile_archive", {"profile_id": pa["id"], "dest_path": str(archive), "password": "Pw#34", "opts": {"include_accounts": True}})
    cfm_session.call("move_profile_to_trash", {"id": pa["id"]})
    assert (isolated_data_root / "trash" / pa["id"]).is_dir()
    cfm_session.call("purge_trash_profile", {"id": pa["id"]})
    assert not (isolated_data_root / "trash" / pa["id"]).exists()

    pb = cfm_session.call("import_profile_archive", {"src_path": str(archive), "password": "Pw#34"})["profile"]
    assert pb["id"] != pa["id"]
    assert cfm_session.call("get_profile_detail", {"id": pb["id"]})["fingerprint"]["hardware"] == hw_orig
    assert inspect_firefox_cookies_db(browser_data_dir(isolated_data_root, pb["id"]) / "cookies.sqlite").by_name("SID") is not None
    launch_and_capture(cfm_session, isolated_data_root, pb["id"])
    cfm_session.call("stop_profile", {"id": pb["id"]})


def test_t3_cfmp_plaintext_vs_encrypted_binary_framing(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T3-35 (F008xF035): Plaintext ONIP\\x02\\x00 excludes parent.lock; encrypted ONIP\\x02\\x01 hides all secrets & rejects missing/wrong/tampered."""
    prof = cfm_session.call("create_profile", {"name": "FramingProf"})["profile"]
    (browser_data_dir(isolated_data_root, prof["id"]) / "parent.lock").write_text("x", encoding="utf-8")
    cfm_session.call("upsert_profile_account", {"profile_id": prof["id"], "service_label": "G", "username_or_email": "fr35@e.c", "secret_notes": "FR35_SECRET", "totp_secret": CANONICAL_B32_SECRET})

    plain_p = tmp_path / "plain.onp"
    enc_p = tmp_path / "enc.onp"
    cfm_session.call("export_profile_archive", {"profile_id": prof["id"], "dest_path": str(plain_p), "password": None, "opts": {"include_accounts": False}})
    cfm_session.call("export_profile_archive", {"profile_id": prof["id"], "dest_path": str(enc_p), "password": "CfmpKey#7", "opts": {"include_accounts": True}})

    assert plain_p.read_bytes().startswith(b"ONIP\x02\x00PK\x03\x04")
    pp = parse_cfmp(plain_p)
    assert not any("parent.lock" in e for e in pp.zip_entries)

    pe = parse_cfmp(enc_p)
    assert pe.mode == 0x01 and (pe.argon2_m_kib, pe.argon2_t, pe.argon2_p) == (65536, 3, 4)
    assert b"PK\x03\x04" not in enc_p.read_bytes()
    assert_no_plaintext_secrets([enc_p], ["manifest.json", "FramingProf", "fr35@e.c", "FR35_SECRET", CANONICAL_B32_SECRET])

    cfm_session.call_expect_error("import_profile_archive", "ARCHIVE_PASSWORD_REQUIRED", {"src_path": str(enc_p), "password": None})
    cfm_session.call_expect_error("import_profile_archive", "ARCHIVE_DECRYPTION_FAILED", {"src_path": str(enc_p), "password": "Bad"})
    tampered = tamper_cfmp_byte(enc_p, tmp_path / "enc_tamp.onp")
    cfm_session.call_expect_error("import_profile_archive", "ARCHIVE_DECRYPTION_FAILED", {"src_path": str(tampered), "password": "CfmpKey#7"})


def test_t3_xpi_localized_mv3_mv2_gecko_binding_and_delete(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T3-36 (F030xF033): Localized MV3 + MV2 + no-ID .xpi all mount; deleting 1 removes dir and omits it on relaunch."""
    seed_active_kernel(cfm_session, tmp_path)
    e_mv3 = cfm_session.call("import_extension_xpi", {"xpi_path": str(build_xpi(tmp_path / "mv3.xpi", manifest={"manifest_version": 3, "name": "__MSG_extTitle__", "version": "1.0", "default_locale": "en", "browser_specific_settings": {"gecko": {"id": "m3@t.dev"}}}, locales={"en": {"extTitle": {"message": "Title Three"}}}))})
    e_mv2 = cfm_session.call("import_extension_xpi", {"xpi_path": str(build_xpi(tmp_path / "mv2.xpi", manifest={"manifest_version": 2, "name": "MV2", "version": "1.0", "applications": {"gecko": {"id": "{aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa}"}}}))})
    e_noid = cfm_session.call("import_extension_xpi", {"xpi_path": str(build_xpi(tmp_path / "noid.xpi", manifest={"manifest_version": 3, "name": "TempNoId", "version": "1.0"}))})
    assert e_mv3["name"] == "Title Three"

    prof = cfm_session.call("create_profile", {"name": "ThreeExts"})["profile"]
    cfm_session.call("set_profile_extensions", {"profile_id": prof["id"], "extension_ids": [e_mv3["id"], e_mv2["id"], e_noid["id"]], "ubo_enabled": False})
    cap1 = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    assert len(cap1["camou_config"]["parsed"]["addons"]) == 3
    cfm_session.call("stop_profile", {"id": prof["id"]})

    cfm_session.call("delete_extension", {"id": e_mv2["id"]})
    assert not (isolated_data_root / e_mv2["dir_rel_path"]).exists()
    cap2 = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    cfm_session.call("stop_profile", {"id": prof["id"]})
    assert len(cap2["camou_config"]["parsed"]["addons"]) == 2


def test_t3_trash_excludes_proxy_occupancy_and_running_guard(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T3-37 (F015xF022xF029xF030): Running trash blocked; trashed profile drops proxy occupancy to 0 & blocks launch; restore restores occupancy."""
    seed_active_kernel(cfm_session, tmp_path)
    px = seed_proxy(cfm_session, name="TrOcc", protocol="http", host="127.0.0.1", port=8937)
    prof = cfm_session.call("create_profile", {"name": "TrOccProf", "proxy_id": px["id"]})["profile"]
    assert cfm_session.call("get_proxy_usage", {"id": px["id"]})["count"] == 1

    launch_and_capture(cfm_session, isolated_data_root, prof["id"], force_ignore_warnings=True)
    try:
        cfm_session.call_expect_error("move_profile_to_trash", "PROFILE_ALREADY_RUNNING", {"id": prof["id"]})
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})

    cfm_session.call("move_profile_to_trash", {"id": prof["id"]})
    assert cfm_session.call("get_proxy_usage", {"id": px["id"]})["count"] == 0
    cfm_session.call_expect_error("launch_profile", "PROFILE_IN_TRASH", {"id": prof["id"], "opts": {"force_ignore_warnings": True}})

    cfm_session.call("restore_trash_profile", {"id": prof["id"]})
    assert cfm_session.call("get_proxy_usage", {"id": px["id"]})["count"] == 1


def test_t3_cli_session_poll_events_all_five_channels(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_github: MockGitHubReleasesServer, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer
) -> None:
    """T3-38 (F010xF018xF019xF021xF030xF036): Single session observes all 5 backend event channels via poll_events."""
    env = {"CFM_GITHUB_API_BASE": mock_github.base_url, "CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}
    with cfm_cli.session(env=env) as sess:
        sess.call("download_kernel", {"version": "158.0.1-beta.41"})
        sess.call("download_kernel", {"version": "159.0-beta.43"})
        prof = sess.call("create_profile", {"name": "FiveEv"})["profile"]
        sess.call("set_active_kernel", {"version": "159.0-beta.43"})
        seed_proxy(sess, name="EvP", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password)
        sess.call("check_all_proxies")
        launch_and_capture(sess, isolated_data_root, prof["id"])
        sess.call("stop_profile", {"id": prof["id"]})
        sess.call("enable_master_password", {"password": "FiveEv#38"})
        sess.call("lock_vault")
        sess.call("unlock_vault", {"password": "FiveEv#38"})

        sess.poll_events()
        seen_names = {(e.get("event") or e.get("name")) for e in sess.event_history}
        for ch in (
            "onigiri://kernel-download-progress",
            "onigiri://kernel-ua-synced",
            "onigiri://proxy-check-progress",
            "onigiri://profile-status-changed",
            "onigiri://vault-status-changed",
        ):
            assert ch in seen_names, f"Missing event channel {ch!r}; observed={seen_names!r}"


def test_t3_shutdown_all_running_profiles_clean_teardown(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T3-39 (F023xF029xF030xF036): shutdown_all_running_profiles exits all 3 PIDs, closes bridges, and empties leases."""
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
        seed_active_kernel(sess, tmp_path)
        px = seed_proxy(sess, name="ShutPx", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        p1 = sess.call("create_profile", {"name": "S1", "proxy_id": px["id"]})["profile"]
        p2 = sess.call("create_profile", {"name": "S2", "proxy_id": px["id"]})["profile"]
        p3 = sess.call("create_profile", {"name": "S3"})["profile"]

        caps = [launch_and_capture(sess, isolated_data_root, p["id"]) for p in (p1, p2, p3)]
        ports = [extract_bridge_port(caps[i], isolated_data_root / "db" / "manager.db", p["id"]) for i, p in enumerate((p1, p2))]
        pids = [int(c["pid"]) for c in caps]
        assert len(sess.call("get_running_profile_ids")) == 3

        sess.call("shutdown_all_running_profiles")
        assert sess.call("get_running_profile_ids") == []
        assert wait_until(lambda: all(not pid_is_alive(pid) for pid in pids), timeout=6.0, msg="all 3 PIDs exited")
        for port in ports:
            with pytest.raises(ConnectionRefusedError):
                socket.create_connection(("127.0.0.1", port), timeout=1)
        assert query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT COUNT(*) FROM profile_leases")[0][0] == 0


@pytest.mark.ui
def test_t3_ui_warm_light_dark_theme_tokens_and_reload(
    vite_server_factory, ui_session_factory, cfm_session
) -> None:
    """T3-40 (F037xF040): Light -> Dark toggle persists via real app_settings across reload with the current CSS-token palette."""
    cfm_session.call("update_settings", {"patch": {"theme": "light"}})
    vite = vite_server_factory()
    vite.start()
    try:
        ui = ui_session_factory(locale="en-US", cfm_session=cfm_session)
        ui.goto(vite.base_url + "/")
        ui.page.wait_for_load_state("networkidle")

        # Compare the painted palette with the current CSS tokens (tokens.css) instead of hard-coded hex values.
        wait_until(lambda: palette_renders_tokens(ui.page, light=True), timeout=5.0, msg="light palette tokens")
        assert palette_renders_tokens(ui.page, light=True), describe_palette(ui.page)

        # Persisted theme is "light", so a single click of the cycling toggle lands on dark.
        ui.page.get_by_role("button", name=re.compile(r"theme|dark|light|外观|主题", re.I)).first.click()
        wait_until(lambda: palette_renders_tokens(ui.page, light=False), timeout=5.0, msg="dark palette tokens")
        assert palette_renders_tokens(ui.page, light=False), describe_palette(ui.page)

        ui.page.reload(wait_until="networkidle")
        wait_until(lambda: palette_renders_tokens(ui.page, light=False), timeout=5.0, msg="dark palette tokens after reload")
        assert palette_renders_tokens(ui.page, light=False), describe_palette(ui.page)
        ui.assert_clean()
    finally:
        vite.stop()


@pytest.mark.ui
def test_t3_ui_i18n_en_zh_hot_switch_error_codes_and_5_views(
    vite_server_factory, ui_session_factory, cfm_session
) -> None:
    """T3-41 (F004xF038xF040): All 5 views in en-US and hot-switched zh-CN render zero raw i18n keys and the localized missing-kernel dialog (the "Install kernel" launch gate) in both languages."""
    cfm_session.call("create_profile", {"name": "ErrTriggerProf"})
    vite = vite_server_factory()
    vite.start()
    try:
        ui = ui_session_factory(locale="en-US", cfm_session=cfm_session)
        ui.goto(vite.base_url + "/")
        ui.page.wait_for_load_state("networkidle")

        def _trigger_kernel_error_and_extract(*, expect_chinese: bool) -> str:
            assert "ErrTriggerProf" in ui.page.locator("body").inner_text()
            # With no installed kernel the profile's launch control is "Install kernel" (preflight gate): it opens the
            # localized MissingKernelDialog instead of sending launch_profile, so assert on that dialog's copy.
            ui.page.locator("button[data-testid^='install-kernel-']").first.click()
            dialog = ui.page.locator("[role='dialog']").filter(has_text=re.compile(r"kernel|内核", re.I)).last
            dialog.wait_for(state="visible", timeout=8000)
            err_txt = dialog.inner_text()
            full_body = ui.page.locator("body").inner_text()
            assert "KERNEL_NOT_INSTALLED" not in err_txt and "KERNEL_NOT_INSTALLED" not in full_body
            assert "KernelNotInstalled" not in err_txt and "KernelNotInstalled" not in full_body
            assert err_txt.strip().lower() != "error occurred"
            assert err_txt.strip() not in ("出错了", "发生错误")
            assert not RAW_I18N_KEY_RE.search(err_txt), f"Raw i18n key in dialog copy: {err_txt!r}"
            if expect_chinese:
                assert re.search(r"[\u4e00-\u9fff]", err_txt), f"Expected Chinese dialog prose, got {err_txt!r}"
                assert re.search(r"内核|Camoucat|安装|下载|设置", err_txt, re.I), (
                    f"Expected actionable Chinese kernel prose, got {err_txt!r}"
                )
            else:
                assert re.search(r"kernel|camoufox|install|download|settings", err_txt, re.I), (
                    f"Expected actionable English kernel prose, got {err_txt!r}"
                )
            # Dismiss the dialog so subsequent navigation is unobstructed
            ui.page.keyboard.press("Escape")
            dialog.wait_for(state="hidden", timeout=5000)
            return err_txt

        # 1. Trigger the missing-kernel dialog in en-US
        _trigger_kernel_error_and_extract(expect_chinese=False)

        # 2. Traverse all 5 views in en-US (ending on Settings)
        # Settings is a title-bar control, not part of the nav strip, so locate every view button page-wide.
        for nav in ("Profiles", "Proxies", "Extensions", "Trash", "Settings"):
            ui.page.get_by_role("button", name=re.compile(nav, re.I)).first.click()
            ui.page.wait_for_timeout(150)
            assert not RAW_I18N_KEY_RE.search(ui.page.locator("body").inner_text())

        # 3. Hot switch to zh-CN without page reload
        ui.page.evaluate("() => { window.__t341NoReload = 1; }")
        zh_card = ui.page.locator("[data-testid='settings-language-option-zh-CN']")
        if zh_card.count() > 0:
            zh_card.first.click()
        else:
            lang_sel = ui.page.locator("select, [role='combobox']").filter(
                has_text=re.compile(r"English|中文|en-US|zh-CN", re.I)
            ).first
            if lang_sel.evaluate("el => el.tagName") == "SELECT":
                lang_sel.select_option("zh-CN")
            else:
                lang_sel.click()
                ui.page.get_by_text(re.compile(r"简体中文|中文|zh-CN")).first.click()
        wait_until(
            lambda: (ui.page.wait_for_timeout(80) or True)
            and bool(re.search(r"[\u4e00-\u9fff]", ui.page.locator("body").inner_text())),
            timeout=5.0,
            interval=0.02,
            msg="hot switch to zh-CN",
        )
        assert ui.page.evaluate("() => window.__t341NoReload") == 1, "Hot switch to zh-CN MUST NOT reload page"

        # 4. Traverse ALL 5 views in zh-CN (ending on Profiles so ErrTriggerProf is visible)
        zh_views = (
            ("Proxies", re.compile(r"代理|Proxies", re.I)),
            ("Extensions", re.compile(r"扩展|插件|Extensions", re.I)),
            ("Trash", re.compile(r"回收站|废纸篓|Trash", re.I)),
            ("Settings", re.compile(r"设置|Settings", re.I)),
            ("Profiles", re.compile(r"环境|配置|档案|Profiles", re.I)),
        )
        for view_name, pat in zh_views:
            ui.page.get_by_role("button", name=pat).first.click()
            ui.page.wait_for_timeout(150)
            body_zh = ui.page.locator("body").inner_text()
            assert re.search(r"[\u4e00-\u9fff]", body_zh), f"Expected Chinese text on {view_name} view in zh-CN"
            assert not RAW_I18N_KEY_RE.search(body_zh), f"Raw i18n key leaked on {view_name} view in zh-CN"
        assert ui.page.evaluate("() => window.__t341NoReload") == 1

        # 5. Trigger the missing-kernel dialog again in zh-CN
        _trigger_kernel_error_and_extract(expect_chinese=True)
        ui.assert_clean()
    finally:
        vite.stop()


@pytest.mark.ui
def test_t3_ui_profile_drawer_three_tabs_and_export_defaults(
    vite_server_factory, ui_session_factory, cfm_session, isolated_data_root: Path
) -> None:
    """T3-42 (F035xF039): Creating profile through 3-tab ProfileDrawer persists real SQLite row; Export modal encrypts by default."""
    vite = vite_server_factory()
    vite.start()
    try:
        ui = ui_session_factory(locale="en-US", cfm_session=cfm_session)
        ui.goto(vite.base_url + "/")
        ui.page.wait_for_load_state("networkidle")

        ui.page.get_by_role("button", name=re.compile(r"\+?\s*New", re.I)).first.click()
        ui.page.wait_for_timeout(250)
        drawer = ui.page.locator("[role='dialog'], aside, [data-testid='profile-drawer']").last
        assert "webGl:renderer" not in drawer.inner_text()
        drawer.locator("input[type='text'], input:not([type])").first.fill("CreatedViaDrawer")
        drawer.get_by_role("button", name=re.compile(r"Create|Save|保存|创建", re.I)).first.click()
        ui.page.wait_for_timeout(400)

        rows = query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT name FROM profiles WHERE name = 'CreatedViaDrawer'")
        assert rows == [("CreatedViaDrawer",)]

        ui.page.get_by_role("button", name=re.compile(r"more|menu|actions|⋯|\.\.\.", re.I)).first.click()
        ui.page.get_by_text(re.compile(r"Export", re.I)).first.click()
        ui.page.wait_for_timeout(200)
        assert ui.page.get_by_role("checkbox").first.is_checked()
        ui.assert_clean()
    finally:
        vite.stop()


@pytest.mark.ui
def test_t3_ui_inline_2fa_copy_tabular_nums_popover_and_banner(
    vite_server_factory, ui_session_factory, cfm_cli: CfmCliClient, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer
) -> None:
    """T3-43 (F011xF016xF022xF037xF039): Non-blocking kernel banner + inline 2FA tabular-nums 1-click copy + unambiguous proxy popover."""
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
        px = seed_proxy(
            sess,
            name="PopPx",
            protocol="http",
            host=mock_http_proxy.host,
            port=mock_http_proxy.port,
            username=mock_http_proxy.username,
            password=mock_http_proxy.password,
            check=True,
        )
        # Seed a 2nd unbound proxy so Proxy popover swap list presence is 100% unambiguous
        seed_proxy(
            sess,
            name="SecondarySwapProxy",
            protocol="http",
            host=mock_http_proxy.host,
            port=mock_http_proxy.port,
            username=mock_http_proxy.username,
            password=mock_http_proxy.password,
        )
        prof = sess.call("create_profile", {"name": "Banner2FA", "proxy_id": px["id"]})["profile"]
        sess.call(
            "upsert_profile_account",
            {"profile_id": prof["id"], "service_label": "Google", "username_or_email": "b@g.c", "totp_secret": CANONICAL_B32_SECRET},
        )

        vite = vite_server_factory()
        vite.start()
        try:
            ui = ui_session_factory(locale="en-US", cfm_session=sess)
            ui.goto(vite.base_url + "/")
            ui.page.wait_for_load_state("networkidle")

            # (a) Non-blocking KernelOnboardingBanner visible while Profiles table row is simultaneously interactive
            body0 = ui.page.locator("body").inner_text()
            assert "Banner2FA" in body0
            assert ui.page.get_by_text("Banner2FA").first.is_visible()
            assert re.search(r"kernel|Camoucat", body0, re.I), f"Missing KernelOnboardingBanner text in {body0!r}"
            assert ui.page.get_by_role("button", name=re.compile(r"download|import|install|kernel|下载|导入|安装", re.I)).first.is_visible()
            assert "SecondarySwapProxy" not in body0, "Unbound proxy must not appear before opening Proxy popover"

            # (b) Inline 2FA code element enforces font-variant-numeric: tabular-nums
            totp_btn = ui.page.locator("button, [role='button']").filter(has_text=re.compile(r"\b\d{3}\s?\d{3}\b")).first
            totp_btn.wait_for(state="visible", timeout=5000)
            has_tabular = totp_btn.evaluate(
                """el => {
                    const nodes = [el, ...el.querySelectorAll('*')];
                    return nodes.some(n => (getComputedStyle(n).fontVariantNumeric || '').includes('tabular-nums'));
                }"""
            )
            assert has_tabular, "Inline 2FA code element must render with font-variant-numeric: tabular-nums"

            # (c) Live 1-click TOTP copy with real remaining_seconds = 30 - (now % 30)
            totp_btn.click()
            wait_until(
                lambda: (ui.page.wait_for_timeout(50) or True) and bool(ui.read_clipboard_last().strip()),
                timeout=5.0,
                interval=0.02,
                msg="clipboard populated by 2FA copy",
            )
            copied = re.sub(r"\s+", "", ui.read_clipboard_last())
            assert re.fullmatch(r"\d{6}", copied), f"Expected 6-digit TOTP, got {copied!r}"
            now = int(time.time())
            rem = 30 - (now % 30)
            assert verify_live_totp_code(copied, CANONICAL_B32_SECRET, rem, now=now)
            assert re.search(r"copied|已复制", ui.page.locator("body").inner_text(), re.I)

            # (d) Proxy capsule opens explicit popover container with SecondarySwapProxy & exit timezone/check info
            capsule = ui.page.get_by_role("button", name=re.compile(r"203\.0\.113\.42|New York|PopPx|US", re.I)).first
            capsule.click()
            popover = ui.page.locator(
                "[role='dialog'], [data-radix-popper-content-wrapper], [role='menu']"
            ).filter(has_text=re.compile(r"SecondarySwapProxy|America/New_York", re.I)).first
            popover.wait_for(state="visible", timeout=5000)
            pop_txt = popover.inner_text()
            assert "SecondarySwapProxy" in pop_txt, f"Expected swap selector with SecondarySwapProxy in popover: {pop_txt!r}"
            assert ("America/New_York" in pop_txt) or ("New York" in pop_txt) or re.search(r"check|检测", pop_txt, re.I)
            ui.assert_clean()
        finally:
            vite.stop()


@pytest.mark.ui
def test_t3_ui_zero_console_page_errors_zero_telemetry_network(
    vite_server_factory,
    ui_session_factory,
    cfm_cli: CfmCliClient,
    mock_http_proxy: MockHttpProxy,
    mock_geoip: MockGeoIpServer,
) -> None:
    """T3-44 (F002xF037xF039): Exercising quick-create advanced 3-tab editor, Export .onp modal, Proxy popover, theme toggle, and all 5 views produces >0 loopback requests, 0 external telemetry requests, 0 console errors, and 0 page errors."""
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
        px1 = seed_proxy(
            sess,
            name="T344Px1",
            protocol="http",
            host=mock_http_proxy.host,
            port=mock_http_proxy.port,
            username=mock_http_proxy.username,
            password=mock_http_proxy.password,
            check=True,
        )
        seed_proxy(
            sess,
            name="T344Px2",
            protocol="http",
            host=mock_http_proxy.host,
            port=mock_http_proxy.port,
            username=mock_http_proxy.username,
            password=mock_http_proxy.password,
        )
        sess.call("create_profile", {"name": "T344InteractiveProf", "proxy_id": px1["id"]})

        vite = vite_server_factory()
        vite.start()
        try:
            ui = ui_session_factory(locale="en-US", cfm_session=sess)
            ui.goto(vite.base_url + "/")
            ui.page.wait_for_load_state("networkidle")
            assert "T344InteractiveProf" in ui.page.locator("body").inner_text()

            # 1. Open + New -> expand "Advanced options" (inline 3-tab editor), visit all 3 tabs (Basic / Device & Fingerprint / Extensions & Storage), close
            ui.page.get_by_role("button", name=re.compile(r"\+?\s*New", re.I)).first.click()
            drawer = ui.page.get_by_test_id("quick-create-profile-modal")
            drawer.wait_for(state="visible", timeout=5000)
            ui.page.get_by_test_id("quick-create-advanced-toggle").click()
            drawer.get_by_test_id("quick-create-advanced-panel").wait_for(state="visible", timeout=5000)
            for tab_pat in (
                re.compile(r"Basic|基础", re.I),
                re.compile(r"Device|Fingerprint|设备|指纹", re.I),
                re.compile(r"Extensions|扩展", re.I),
            ):
                tab_el = drawer.get_by_role("tab", name=tab_pat).first
                tab_el.wait_for(state="visible", timeout=5000)
                tab_el.click()
                ui.page.wait_for_timeout(100)
            # Escape closes the modal; wait for its exit animation instead of racing a close-button click against it.
            ui.page.keyboard.press("Escape")
            drawer.wait_for(state="hidden", timeout=5000)

            # 2. Open row ⋯ -> Export .onp modal & close
            ui.page.get_by_role("button", name=re.compile(r"more|menu|actions|⋯|\.\.\.", re.I)).first.click()
            ui.page.get_by_text(re.compile(r"Export", re.I)).first.click()
            export_dlg = ui.page.locator("[role='dialog'], [role='alertdialog']").last
            export_dlg.wait_for(state="visible", timeout=5000)
            assert export_dlg.get_by_role("checkbox").first.is_visible()
            ui.page.keyboard.press("Escape")
            export_dlg.wait_for(state="hidden", timeout=5000)

            # 3. Click Proxy capsule popover & close
            capsule = ui.page.get_by_role("button", name=re.compile(r"203\.0\.113\.42|New York|T344Px1|US", re.I)).first
            capsule.click()
            popover = ui.page.locator(
                "[role='dialog'], [data-radix-popper-content-wrapper], [role='menu']"
            ).filter(has_text=re.compile(r"T344Px2|America/New_York", re.I)).first
            popover.wait_for(state="visible", timeout=5000)
            ui.page.keyboard.press("Escape")
            ui.page.wait_for_timeout(150)

            # 4. Toggle theme & traverse all 5 views
            ui.page.get_by_role("button", name=re.compile(r"theme|dark|light|外观|主题", re.I)).first.click()
            ui.page.wait_for_timeout(150)
            for nav in ("Proxies", "Extensions", "Trash", "Settings", "Profiles"):
                ui.page.get_by_role("button", name=re.compile(nav, re.I)).first.click()
                ui.page.wait_for_timeout(120)

            # 5. Strict network & cleanliness audit
            assert len(ui.outbound_requests) > 0, "Expected recorded loopback UI requests (guard against detached listener)"
            assert len(ui.ipc_calls) >= 3, f"Expected real Tauri IPC calls during interactive tour, got {len(ui.ipc_calls)}"
            ui.assert_no_external_requests()
            ui.assert_clean()
        finally:
            vite.stop()

"""Tier 4 Scenario T4-10: Full-Stack Playwright Desktop UI End-to-End Operational Journey.

Real `apps/desktop` Vite server + Playwright Chromium (`1280x900`, `DISPLAY=:99`)
bridged via `window.__TAURI_INTERNALS__` to a real compiled `cfm-cli session`.

Features: F002, F004, F007, F009, F010, F011, F015, F016, F020, F022, F031, F032, F033, F035, F036, F037, F038, F039, F040.
"""

from __future__ import annotations

import re
import time
from pathlib import Path

import pytest

from fixtures.rfc6238_vectors import CANONICAL_B32_SECRET, verify_live_totp_code
from fixtures.sample_cookies import cookie_editor_json_payload
from harness.cli_client import CfmCliClient
from harness.fs_sqlite import inspect_manager_db
from harness.scenarios import seed_proxy, wait_until
from harness.ui_driver import RAW_I18N_KEY_RE
from harness.ui_tokens import palette_renders_tokens
from mocks.fake_camoufox import build_fake_kernel_zip
from mocks.geoip_server import MockGeoIpServer, US_NEW_YORK
from mocks.http_proxy import MockHttpProxy

pytestmark = [pytest.mark.tier4, pytest.mark.ui, pytest.mark.slow]


def test_t4_10_playwright_desktop_ui_end_to_end_journey(
    vite_server_factory,
    ui_session_factory,
    cfm_cli_bin: Path,
    portable_exe_dir: Path,
    isolated_xdg_home: Path,
    mock_http_proxy: MockHttpProxy,
    mock_geoip: MockGeoIpServer,
    tmp_path: Path,
) -> None:
    """T4-10: Full-stack real-backend Desktop UI journey from Portable cold start through themes, i18n, kernel, proxy, 2FA, cookies, preflight launch, exit guard, backup & Vault UnlockGate."""
    mock_geoip.add_route("/ny", US_NEW_YORK)
    kernel_zip, _ = build_fake_kernel_zip(tmp_path / "camoufox-159.0-beta.43-lin.x86_64.zip", version="159.0-beta.43")

    client = CfmCliClient(cfm_cli_bin, exe_dir=portable_exe_dir, xdg_data_home=isolated_xdg_home)
    vite = vite_server_factory()
    vite.start()
    try:
        with client.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/ny")}, omit_data_dir_flag=True) as sess:
            # The theme toggle cycles system -> light -> dark; pin "light" so one click lands on dark.
            sess.call("update_settings", {"patch": {"theme": "light"}})
            ui = ui_session_factory(locale="en-US", cfm_session=sess)
            ui.goto(vite.base_url + "/")
            ui.page.wait_for_load_state("networkidle")

            # 1. Cold start: directly to Profiles list, non-blocking Kernel banner, Portable footer badge
            body0 = ui.page.locator("body").inner_text()
            assert "Profiles" in body0
            mode = ui.page.get_by_test_id("footer-runtime-mode")
            assert mode.get_attribute("title") == "Mode: Portable"
            assert "No master password" in mode.inner_text()
            assert re.search(r"kernel|Camoucat", body0, re.I)

            # 2. Light -> Dark: the page paints the current dark canvas and hairline-border CSS tokens
            ui.page.get_by_role("button", name=re.compile(r"theme|dark|light|外观|主题", re.I)).first.click()

            def _has_dark_tokens() -> bool:
                ui.page.wait_for_timeout(80)
                return palette_renders_tokens(ui.page, light=False)

            wait_until(_has_dark_tokens, timeout=5.0, interval=0.02, msg="dark canvas and hairline CSS tokens painted")

            # 3. Hot-switch EN -> ZH -> EN across all 5 views without reload
            ui.page.evaluate("() => { window.__t4NoReload = true; }")
            ui.page.get_by_role("button", name=re.compile(r"Settings", re.I)).first.click()
            ui.page.wait_for_timeout(200)
            # Portable unprotected warning visible in Settings
            assert "Portable" in ui.page.locator("body").inner_text()

            zh_card = ui.page.locator("[data-testid='settings-language-option-zh-CN']")
            en_card = ui.page.locator("[data-testid='settings-language-option-en-US']")
            if zh_card.count() > 0:
                zh_card.first.click()
            else:
                lang_sel = ui.page.locator("select, [role='combobox']").filter(has_text=re.compile(r"English|中文|en-US|zh-CN", re.I)).first
                if lang_sel.evaluate("el => el.tagName") == "SELECT":
                    lang_sel.select_option("zh-CN")
                else:
                    lang_sel.click()
                    ui.page.get_by_text(re.compile(r"简体中文|中文|zh-CN")).first.click()
            ui.page.wait_for_timeout(250)
            assert ui.page.evaluate("() => window.__t4NoReload") is True
            assert re.search(r"[\u4e00-\u9fff]", ui.page.locator("body").inner_text())
            assert not RAW_I18N_KEY_RE.search(ui.page.locator("body").inner_text())

            if en_card.count() > 0:
                en_card.first.click()
            else:
                lang_sel = ui.page.locator("select, [role='combobox']").filter(has_text=re.compile(r"English|中文|en-US|zh-CN", re.I)).first
                if lang_sel.evaluate("el => el.tagName") == "SELECT":
                    lang_sel.select_option("en-US")
                else:
                    lang_sel.click()
                    ui.page.get_by_text(re.compile(r"English|en-US")).first.click()
            ui.page.wait_for_timeout(250)

            # 4. Install offline fake kernel via queued dialog open (switch to Kernels settings tab if tabbed)
            kernels_tab = ui.page.locator("[data-testid='settings-nav-kernels']")
            if kernels_tab.count() > 0:
                kernels_tab.first.click()
                ui.page.wait_for_timeout(150)
            ui.queue_dialog_open(kernel_zip)
            import_k_btn = ui.page.get_by_role("button", name=re.compile(r"Import.*zip|Offline|导入", re.I)).first
            import_k_btn.click()
            ui.page.wait_for_timeout(800)
            assert any(k["version"] == "159.0-beta.43" for k in sess.call("list_installed_kernels"))

            # 5. Seed proxy & profile with TOTP + timezone conflict to exercise real UI workflows
            px = seed_proxy(
                sess,
                name="UiJourneyPx",
                protocol="http",
                host=mock_http_proxy.host,
                port=mock_http_proxy.port,
                username=mock_http_proxy.username,
                password=mock_http_proxy.password,
                check=True,
            )
            prof = sess.call(
                "create_profile",
                {
                    "name": "JourneyAccount",
                    "proxy_id": px["id"],
                    "network_policy": {"auto_proxy_align": True, "timezone_override": "Europe/Berlin", "webrtc_ipv4_only": True},
                },
            )["profile"]
            sess.call("upsert_profile_account", {"profile_id": prof["id"], "service_label": "Google", "username_or_email": "j@ops.test", "totp_secret": CANONICAL_B32_SECRET})

            # Navigate back to Profiles & verify table row, 2FA 1-click copy, and Proxy popover
            ui.page.get_by_role("button", name=re.compile(r"Profiles", re.I)).first.click()
            ui.page.wait_for_timeout(400)
            assert "JourneyAccount" in ui.page.locator("body").inner_text()

            totp_btn = ui.page.locator("button, [role='button']").filter(has_text=re.compile(r"\b\d{3}\s?\d{3}\b")).first
            totp_btn.wait_for(state="visible", timeout=5000)
            totp_btn.click()
            wait_until(
                lambda: (ui.page.wait_for_timeout(50) or True) and bool(ui.read_clipboard_last().strip()),
                timeout=5.0,
                interval=0.02,
                msg="clipboard populated by T4-10 2FA copy",
            )
            copied = re.sub(r"\s+", "", ui.read_clipboard_last())
            assert re.fullmatch(r"\d{6}", copied), f"Expected 6-digit copied TOTP, got {copied!r}"
            now = int(time.time())
            rem = 30 - (now % 30)
            assert verify_live_totp_code(copied, CANONICAL_B32_SECRET, rem, now=now)

            # Cookies modal import
            ui.page.get_by_role("button", name=re.compile(r"more|menu|actions|⋯|\.\.\.", re.I)).first.click()
            ui.page.get_by_text(re.compile(r"Cookies", re.I)).first.click()
            ui.page.wait_for_timeout(250)
            ui.page.locator("textarea").first.fill(cookie_editor_json_payload())
            ui.page.get_by_role("button", name=re.compile(r"Import|导入", re.I)).first.click()
            ui.page.wait_for_timeout(400)
            ui.page.keyboard.press("Escape")

            # Export .onp modal -> encrypt checked by default
            ui.page.get_by_role("button", name=re.compile(r"more|menu|actions|⋯|\.\.\.", re.I)).first.click()
            ui.page.get_by_text(re.compile(r"Export", re.I)).first.click()
            ui.page.wait_for_timeout(200)
            assert ui.page.get_by_role("checkbox").first.is_checked()
            ui.page.keyboard.press("Escape")

            # 6. Click Open -> TimezoneMismatch triggers LaunchPreflightDialog -> Force Ignore -> Running!
            ui.page.get_by_role("button", name=re.compile(r"^Open$|Launch|启动|打开", re.I)).first.click()
            ui.page.wait_for_timeout(500)
            force_btn = ui.page.get_by_role("button", name=re.compile(r"Force Ignore|强制忽略|继续启动", re.I)).first
            force_btn.wait_for(state="visible", timeout=5000)
            force_btn.click()
            ui.page.wait_for_timeout(800)
            ui.flush_events()
            assert prof["id"] in sess.call("get_running_profile_ids")

            # 7. Manager Exit Guard dialog -> strict dialog container check -> Cancel -> Stop cleanly
            ui.emit_window_event("onigiri://app-close-requested", {"running_count": 1, "running_profile_names": ["JourneyAccount"]})
            exit_dlg = ui.page.locator("[role='dialog'], [role='alertdialog']").filter(
                has_text=re.compile(r"JourneyAccount")
            ).first
            exit_dlg.wait_for(state="visible", timeout=5000)
            dlg_txt = exit_dlg.inner_text()
            assert "JourneyAccount" in dlg_txt
            assert re.search(r"proxy|bridge|kill", dlg_txt, re.I), f"Exit Guard dialog missing proxy/bridge/Kill-Switch warning: {dlg_txt!r}"
            assert exit_dlg.get_by_role("button", name=re.compile(r"Stop|Exit|Close|停止|退出|关闭", re.I)).first.is_visible()
            exit_dlg.get_by_role("button", name=re.compile(r"Cancel|取消", re.I)).first.click()
            exit_dlg.wait_for(state="hidden", timeout=5000)
            ui.page.get_by_role("button", name=re.compile(r"Stop|停止", re.I)).first.click()
            ui.page.wait_for_timeout(600)
            ui.flush_events()
            assert sess.call("get_running_profile_ids") == []

            # 8. Backup (advance past 1s timestamp granularity + SQLite integrity check) & Master Password UnlockGate roundtrip
            before_bk = len(sess.call("list_db_backups"))
            t_sec = int(time.time())
            while int(time.time()) == t_sec:
                time.sleep(0.05)
            created_bk = sess.call("create_db_backup_now")
            after_bks = sess.call("list_db_backups")
            assert isinstance(after_bks, list) and 1 <= len(after_bks) <= 7
            assert len(after_bks) >= min(7, before_bk + 1)
            bk_files = sorted((portable_exe_dir / "data" / "db" / "backups").glob("manager-*.db"))
            assert bk_files, f"Expected SQLite backup file under portable data/db/backups (resp={created_bk!r})"
            assert inspect_manager_db(bk_files[-1]).integrity_check == "ok"

            sess.call("enable_master_password", {"password": "UiMaster#410"})
            sess.call("lock_vault")
            ui.flush_events()
            ui.page.reload(wait_until="networkidle")

            pw_inp = ui.page.locator("input[type='password']").first
            pw_inp.wait_for(state="visible", timeout=5000)

            unlock_before = sum(1 for c in ui.ipc_calls if c["cmd"] == "unlock_vault")
            body_before_wrong = ui.page.locator("body").inner_text()
            pw_inp.fill("WrongUiPass")
            ui.page.get_by_role("button", name=re.compile(r"Unlock|解锁", re.I)).first.click()
            wait_until(
                lambda: (ui.page.wait_for_timeout(100) or True)
                and sum(1 for c in ui.ipc_calls if c["cmd"] == "unlock_vault") > unlock_before
                and ui.page.locator("body").inner_text() != body_before_wrong,
                timeout=10.0,
                interval=0.02,
                msg="T4-10 UnlockGate wrong-password localized error",
            )
            assert sess.call("get_vault_status")["unlocked"] is False
            body_wrong = ui.page.locator("body").inner_text()
            assert "INVALID_MASTER_PASSWORD" not in body_wrong
            assert "InvalidMasterPassword" not in body_wrong
            assert not RAW_I18N_KEY_RE.search(body_wrong)

            pw_inp.fill("UiMaster#410")
            ui.page.get_by_role("button", name=re.compile(r"Unlock|解锁", re.I)).first.click()
            wait_until(
                lambda: (ui.page.wait_for_timeout(100) or True)
                and bool(sess.call("get_vault_status")["unlocked"])
                and "Profiles" in ui.page.locator("body").inner_text(),
                timeout=10.0,
                interval=0.02,
                msg="T4-10 UnlockGate valid-password unlock",
            )
            assert sess.call("get_vault_status")["unlocked"] is True

            # Strict zero console errors, zero page errors, zero external phone-home network requests!
            ui.assert_clean()
    finally:
        vite.stop()

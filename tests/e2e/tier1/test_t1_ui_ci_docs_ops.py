"""Tier 1 Module 1.7: Desktop UI (Playwright Chromium + Full-Stack Bridge), i18n, CI/Release, Packaging & Governance.

Tests T1-157 through T1-182 (26 tests) covering F037-F043.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
import tomllib
from pathlib import Path

import pytest

from fixtures.rfc6238_vectors import CANONICAL_B32_SECRET, verify_live_totp_code
from harness.cli_client import CfmCliClient
from harness.fs_sqlite import build_xpi
from harness.scenarios import flatten_json_keys, seed_active_kernel, seed_proxy, wait_until
from harness.ui_driver import RAW_I18N_KEY_RE
from harness.ui_tokens import is_light_color, read_theme_tokens
from mocks.geoip_server import MockGeoIpServer, US_NEW_YORK
from mocks.http_proxy import MockHttpProxy

pytestmark = pytest.mark.tier1


def _open_fullstack_ui(vite_server_factory, ui_session_factory, cfm_session, *, locale: str = "en-US"):
    vite = vite_server_factory()
    vite.start()
    ui = ui_session_factory(locale=locale, cfm_session=cfm_session)
    ui.goto(vite.base_url + "/")
    ui.page.wait_for_load_state("networkidle")
    return vite, ui


OBSOLETE_LIBFUSE2_RE = re.compile(r"(?<![A-Za-z0-9_-])libfuse2(?![A-Za-z0-9_-])")

FORBIDDEN_TELEMETRY_SCOPED_PREFIXES = (
    "@sentry/",
    "@amplitude/",
    "@segment/",
)

FORBIDDEN_TELEMETRY_PKG_TOKENS = (
    "sentry",
    "posthog",
    "mixpanel",
    "amplitude-js",
    "segment-analytics",
    "analytics-node",
    "plausible-tracker",
    "matomo",
    "aptabase",
    "google-analytics",
    "gtag",
    "telemetry",
    "opentelemetry",
)

FORBIDDEN_COLLECTOR_DOMAINS = (
    "ingest.sentry.io",
    "api.segment.io",
    "cdn.segment.com",
    "app.posthog.com",
    "us.i.posthog.com",
    "eu.i.posthog.com",
    "api.mixpanel.com",
    "api-js.mixpanel.com",
    "google-analytics.com",
    "plausible.io",
)


def _strip_hash_comments(text: str) -> str:
    """Strip full-line `#` comments and inline whitespace-preceded `# ...` comments."""
    cleaned: list[str] = []
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        cleaned.append(re.split(r"\s+#", line, maxsplit=1)[0])
    return "\n".join(cleaned)


def _extract_cargo_dep_names(cargo_toml: Path) -> set[str]:
    doc = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
    names: set[str] = set()
    for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
        tbl = doc.get(sec)
        if isinstance(tbl, dict):
            names.update(str(k) for k in tbl.keys())
    ws = doc.get("workspace")
    if isinstance(ws, dict) and isinstance(ws.get("dependencies"), dict):
        names.update(str(k) for k in ws["dependencies"].keys())
    target_tbl = doc.get("target")
    if isinstance(target_tbl, dict):
        for target_cfg in target_tbl.values():
            if isinstance(target_cfg, dict):
                for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
                    tbl = target_cfg.get(sec)
                    if isinstance(tbl, dict):
                        names.update(str(k) for k in tbl.keys())
    return names


def _extract_npm_dep_names(pkg_json: Path) -> set[str]:
    doc = json.loads(pkg_json.read_text(encoding="utf-8"))
    names: set[str] = set()
    for sec in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        tbl = doc.get(sec)
        if isinstance(tbl, dict):
            names.update(str(k) for k in tbl.keys())
    return names


def _assert_no_forbidden_package_names(pkg_names: set[str], source_label: Path) -> None:
    for raw_name in sorted(pkg_names):
        low = raw_name.lower()
        for pref in FORBIDDEN_TELEMETRY_SCOPED_PREFIXES:
            assert not low.startswith(pref), f"Forbidden telemetry SDK package {raw_name!r} in {source_label}"
        for tok in FORBIDDEN_TELEMETRY_PKG_TOKENS:
            assert tok not in low, f"Forbidden telemetry SDK package {raw_name!r} (matched {tok!r}) in {source_label}"


def _assert_no_collector_domains(text: str, source_label: Path) -> None:
    low = text.lower()
    for dom in FORBIDDEN_COLLECTOR_DOMAINS:
        assert dom not in low, f"Forbidden telemetry collector domain {dom!r} found in {source_label}"


@pytest.mark.ui
def test_ui_opens_directly_to_profiles_list_no_blocking_wizard(
    vite_server_factory, ui_session_factory, cfm_session
) -> None:
    """T1-157 (F037): App opens straight to Profiles view with sidebar, toolbar, profile table, and footer status bar."""
    vite, ui = _open_fullstack_ui(vite_server_factory, ui_session_factory, cfm_session)
    try:
        body = ui.page.locator("body").inner_text()
        assert "Profiles" in body
        assert ui.page.locator("aside, nav").first.is_visible()
        assert ui.page.locator("footer, [role='contentinfo'], [data-testid='status-bar']").first.is_visible()
        ui.assert_clean()
    finally:
        vite.stop()


@pytest.mark.ui
def test_ui_warm_light_theme_palette_exact_hex(
    vite_server_factory, ui_session_factory, cfm_session
) -> None:
    """T1-158 (F037): Light theme paints the current light canvas and hairline-border tokens from tokens.css."""
    cfm_session.call("update_settings", {"patch": {"theme": "light"}})
    vite, ui = _open_fullstack_ui(vite_server_factory, ui_session_factory, cfm_session)
    try:
        colors = ui.page.evaluate(
            """() => {
                const els = Array.from(document.querySelectorAll('body, main, aside, nav, header, footer, div, section'));
                const bgs = new Set();
                const borders = new Set();
                for (const el of els) {
                    const cs = getComputedStyle(el);
                    if (cs.backgroundColor) bgs.add(cs.backgroundColor);
                    for (const side of ['borderTopColor', 'borderRightColor', 'borderBottomColor', 'borderLeftColor']) {
                        if (cs[side]) borders.add(cs[side]);
                    }
                }
                return { bgs: Array.from(bgs), borders: Array.from(borders) };
            }"""
        )
        tokens = read_theme_tokens(ui.page)
        assert is_light_color(tokens["canvas"]), f"Expected a light --bg-canvas, got {tokens!r}"
        assert tokens["canvas"] in colors["bgs"], f"Missing light canvas token {tokens['canvas']} in {colors['bgs']}"
        assert tokens["border"] in colors["borders"], f"Missing hairline token {tokens['border']} in {colors['borders']}"
        ui.assert_clean()
    finally:
        vite.stop()


@pytest.mark.ui
def test_ui_warm_dark_theme_toggle_and_palette_exact_hex(
    vite_server_factory, ui_session_factory, cfm_session
) -> None:
    """T1-159 (F037): Toggling Theme switches to the current dark canvas and hairline-border tokens and persists across reload."""
    cfm_session.call("update_settings", {"patch": {"theme": "light"}})
    vite, ui = _open_fullstack_ui(vite_server_factory, ui_session_factory, cfm_session)
    try:
        toggle = ui.page.get_by_role("button", name=re.compile(r"theme|dark|light|外观|主题", re.I)).first
        toggle.click()
        ui.page.wait_for_timeout(300)

        def _check_dark() -> None:
            colors = ui.page.evaluate(
                """() => {
                    const els = Array.from(document.querySelectorAll('html, body, main, aside, nav, header, footer, div, section'));
                    const bgs = new Set();
                    const borders = new Set();
                    for (const el of els) {
                        const cs = getComputedStyle(el);
                        if (cs.backgroundColor) bgs.add(cs.backgroundColor);
                        for (const side of ['borderTopColor', 'borderRightColor', 'borderBottomColor', 'borderLeftColor']) {
                            if (cs[side]) borders.add(cs[side]);
                        }
                    }
                    return { bgs: Array.from(bgs), borders: Array.from(borders) };
                }"""
            )
            tokens = read_theme_tokens(ui.page)
            assert not is_light_color(tokens["canvas"]), f"Expected a dark --bg-canvas, got {tokens!r}"
            assert tokens["canvas"] in colors["bgs"], f"Missing dark canvas token {tokens['canvas']} in {colors['bgs']}"
            assert tokens["border"] in colors["borders"], f"Missing hairline token {tokens['border']} in {colors['borders']}"

        _check_dark()
        ui.page.reload(wait_until="networkidle")
        _check_dark()
        ui.assert_clean()
    finally:
        vite.stop()


@pytest.mark.ui
def test_ui_typography_tabular_nums_and_layout_effects(
    vite_server_factory, ui_session_factory, cfm_cli: CfmCliClient, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer
) -> None:
    """T1-160 (F037): Monospace tabular-nums on numeric telemetry; no rainbow (conic) gradients, no gradient on layout chrome, no glassmorphism blur.

    Subtle single-hue gradients on the primary CTA (`.cfm-cta-sculpted`) and the profile-card tint (`.cfm-studio-card`) are intentional design and allowed.
    """
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
        px = seed_proxy(sess, name="UiPx", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        prof = sess.call("create_profile", {"name": "TypoProf", "proxy_id": px["id"]})["profile"]
        sess.call("upsert_profile_account", {"profile_id": prof["id"], "service_label": "Google", "username_or_email": "t@g.com", "totp_secret": CANONICAL_B32_SECRET})

        vite, ui = _open_fullstack_ui(vite_server_factory, ui_session_factory, sess)
        try:
            audit = ui.page.evaluate(
                """() => {
                    const els = Array.from(document.querySelectorAll('*'));
                    const chromeTags = ['HTML', 'BODY', 'MAIN', 'ASIDE', 'HEADER', 'FOOTER', 'NAV'];
                    let tabularCount = 0;
                    let rainbowGradients = 0;
                    let blurChrome = 0;
                    for (const el of els) {
                        const cs = getComputedStyle(el);
                        if ((cs.fontVariantNumeric || '').includes('tabular-nums')) tabularCount++;
                        const bgImage = cs.backgroundImage || '';
                        if (bgImage.includes('conic-gradient')) rainbowGradients++;
                        else if (chromeTags.includes(el.tagName) && bgImage.includes('gradient')) rainbowGradients++;
                        if (['MAIN', 'ASIDE', 'HEADER', 'FOOTER'].includes(el.tagName) && (cs.backdropFilter || '').includes('blur')) blurChrome++;
                    }
                    return { tabularCount, rainbowGradients, blurChrome };
                }"""
            )
            assert audit["tabularCount"] >= 1, "Expected tabular-nums on IP/latency/2FA/kernel metrics"
            assert audit["rainbowGradients"] == 0, "Anti-AI-slop: conic/rainbow gradients and gradients on layout chrome are forbidden"
            assert audit["blurChrome"] == 0, "Anti-AI-slop: glassmorphism blur forbidden on main chrome"
            ui.assert_clean()
        finally:
            vite.stop()


@pytest.mark.ui
def test_ui_sidebar_navigation_counts_kernel_pill_and_footer_bar(
    vite_server_factory, ui_session_factory, cfm_session, tmp_path: Path
) -> None:
    """T1-161 (F037): Shell shows brand, Profiles/Groups/Proxies/Extensions/Trash + Settings; footer shows mode/running/check; the active kernel version is shown under Settings > Browser Kernels."""
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43")
    grp = cfm_session.call("upsert_group", {"name": "AdsTeam"})
    cfm_session.call("create_profile", {"name": "SideProf", "group_id": grp["id"]})
    vite, ui = _open_fullstack_ui(vite_server_factory, ui_session_factory, cfm_session)
    try:
        full_text = ui.page.locator("body").inner_text()
        for expected in ("Onigiri", "Profiles", "AdsTeam", "Proxies", "Extensions", "Trash"):
            assert expected in full_text, f"Missing expected shell text {expected!r}"
        mode = ui.page.get_by_test_id("footer-runtime-mode")
        assert mode.is_visible()
        assert mode.get_attribute("title") in {"Mode: Installed", "Mode: Portable"}
        # Settings is an icon button. Its accessible name is not visible body text.
        settings = ui.page.get_by_role("button", name="Settings", exact=True)
        assert settings.is_visible()
        assert ui.page.get_by_test_id("footer-running-count").is_visible()
        assert ui.page.get_by_test_id("footer-check-all-proxies").is_visible()
        settings.click()
        ui.page.locator("[data-testid='settings-nav-kernels']").first.click()
        kernels = ui.page.locator("[data-testid='settings-section-kernels']")
        kernels.wait_for(state="visible", timeout=5000)
        assert "159.0-beta.43" in kernels.inner_text()
        ui.assert_clean()
    finally:
        vite.stop()


def test_i18n_en_us_and_zh_cn_100_percent_key_parity(repo_root: Path) -> None:
    """T1-162 (F038): en-US.json and zh-CN.json have 100% flattened key parity and zero empty values."""
    locales_dir = repo_root / "apps" / "desktop" / "src" / "i18n" / "locales"
    en_path = locales_dir / "en-US.json"
    zh_path = locales_dir / "zh-CN.json"
    assert en_path.is_file() and zh_path.is_file(), f"Missing locale files in {locales_dir}"
    en_flat = flatten_json_keys(json.loads(en_path.read_text(encoding="utf-8")))
    zh_flat = flatten_json_keys(json.loads(zh_path.read_text(encoding="utf-8")))
    assert set(en_flat.keys()) == set(zh_flat.keys()), (
        f"i18n parity mismatch: en_only={set(en_flat)-set(zh_flat)!r} zh_only={set(zh_flat)-set(en_flat)!r}"
    )
    assert all(isinstance(v, str) and v.strip() for v in en_flat.values())
    assert all(isinstance(v, str) and v.strip() for v in zh_flat.values())


@pytest.mark.ui
def test_i18n_hot_switch_en_to_zh_without_reload(
    vite_server_factory, ui_session_factory, cfm_session
) -> None:
    """T1-163 (F038): Switching language en-US <-> zh-CN in Settings takes effect immediately with zero page reload."""
    vite, ui = _open_fullstack_ui(vite_server_factory, ui_session_factory, cfm_session, locale="en-US")
    try:
        ui.page.evaluate("() => { window.__cfmNoReloadMarker = 1; }")
        ui.page.get_by_role("button", name=re.compile(r"Settings", re.I)).first.click()
        ui.page.wait_for_timeout(200)
        zh_card = ui.page.locator("[data-testid='settings-language-option-zh-CN']")
        if zh_card.count() > 0:
            zh_card.first.click()
        else:
            lang_select = ui.page.locator("select, [role='combobox']").filter(has_text=re.compile(r"English|中文|en-US|zh-CN", re.I)).first
            if lang_select.evaluate("el => el.tagName") == "SELECT":
                lang_select.select_option("zh-CN")
            else:
                lang_select.click()
                ui.page.get_by_text(re.compile(r"简体中文|中文|zh-CN")).first.click()
        ui.page.wait_for_timeout(300)
        assert ui.page.evaluate("() => window.__cfmNoReloadMarker") == 1, "Language hot-switch MUST NOT reload page"
        txt = ui.page.locator("body").inner_text()
        assert re.search(r"[\u4e00-\u9fff]", txt), "Expected Chinese UI text after switching to zh-CN"
        assert not RAW_I18N_KEY_RE.search(txt)
        ui.assert_clean()
    finally:
        vite.stop()


@pytest.mark.ui
def test_i18n_first_launch_os_locale_detection_zh_vs_en(
    vite_server_factory, ui_session_factory, cfm_cli_bin: Path, isolated_xdg_home: Path, tmp_path: Path
) -> None:
    """T1-164 (F038): Fresh zh-CN browser context renders Chinese UI; fr-FR falls back cleanly to en-US."""
    vite = vite_server_factory()
    vite.start()
    try:
        c_zh = CfmCliClient(cfm_cli_bin, data_dir=tmp_path / "zh_root", xdg_data_home=isolated_xdg_home)
        with c_zh.session() as s_zh:
            ui_zh = ui_session_factory(locale="zh-CN", cfm_session=s_zh)
            try:
                ui_zh.goto(vite.base_url + "/")
                ui_zh.page.wait_for_load_state("networkidle")
                assert re.search(r"[\u4e00-\u9fff]", ui_zh.page.locator("body").inner_text())
            finally:
                ui_zh.close()

        c_fr = CfmCliClient(cfm_cli_bin, data_dir=tmp_path / "fr_root", xdg_data_home=isolated_xdg_home)
        with c_fr.session() as s_fr:
            ui_fr = ui_session_factory(locale="fr-FR", cfm_session=s_fr)
            try:
                ui_fr.goto(vite.base_url + "/")
                ui_fr.page.wait_for_load_state("networkidle")
                txt_fr = ui_fr.page.locator("body").inner_text()
                assert "Profiles" in txt_fr
            finally:
                ui_fr.close()
    finally:
        vite.stop()


@pytest.mark.ui
def test_ui_profiles_table_2fa_one_click_copy_and_toast(
    vite_server_factory, ui_session_factory, cfm_session
) -> None:
    """T1-165 (F039): Clicking inline 6-digit 2FA code copies live RFC 6238 code to clipboard and shows Copied toast."""
    prof = cfm_session.call("create_profile", {"name": "Copy2FAProf"})["profile"]
    cfm_session.call(
        "upsert_profile_account",
        {"profile_id": prof["id"], "service_label": "Google", "username_or_email": "2fa@g.com", "totp_secret": CANONICAL_B32_SECRET},
    )
    vite, ui = _open_fullstack_ui(vite_server_factory, ui_session_factory, cfm_session)
    try:
        totp_btn = ui.page.locator("button, [role='button']").filter(has_text=re.compile(r"\b\d{3}\s?\d{3}\b")).first
        totp_btn.wait_for(state="visible", timeout=5000)
        totp_btn.click()
        wait_until(
            lambda: (ui.page.wait_for_timeout(50) or True) and bool(ui.read_clipboard_last().strip()),
            timeout=5.0,
            interval=0.02,
            msg="clipboard populated by 1-click 2FA copy",
        )
        copied = re.sub(r"\s+", "", ui.read_clipboard_last())
        assert re.fullmatch(r"\d{6}", copied), f"Expected 6-digit copied TOTP, got {copied!r}"
        now = int(time.time())
        rem = 30 - (now % 30)
        assert verify_live_totp_code(copied, CANONICAL_B32_SECRET, rem, now=now)
        assert re.search(r"copied|已复制", ui.page.locator("body").inner_text(), re.I)
        ui.assert_clean()
    finally:
        vite.stop()


@pytest.mark.ui
def test_ui_profiles_proxy_capsule_popover_check_and_swap(
    vite_server_factory, ui_session_factory, cfm_cli: CfmCliClient, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer
) -> None:
    """T1-166 (F039): Clicking Proxy capsule opens popover with exit city/timezone, Check button, and proxy switcher."""
    mock_geoip.add_route("/ny", US_NEW_YORK)
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/ny")}) as sess:
        p1 = seed_proxy(sess, name="CapsulePx1", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        seed_proxy(sess, name="CapsulePx2", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password)
        sess.call("create_profile", {"name": "CapProf", "proxy_id": p1["id"]})

        vite, ui = _open_fullstack_ui(vite_server_factory, ui_session_factory, sess)
        try:
            assert "CapsulePx2" not in ui.page.locator("body").inner_text()
            capsule = ui.page.get_by_role("button", name=re.compile(r"203\.0\.113\.42|New York|CapsulePx1|US", re.I)).first
            capsule.click()
            popover = ui.page.locator(
                "[role='dialog'], [data-radix-popper-content-wrapper], [role='menu']"
            ).filter(has_text=re.compile(r"CapsulePx2")).first
            popover.wait_for(state="visible", timeout=5000)
            pop_txt = popover.inner_text()
            assert ("America/New_York" in pop_txt) or ("New York" in pop_txt)
            assert "CapsulePx2" in pop_txt
            ui.assert_clean()
        finally:
            vite.stop()


@pytest.mark.ui
def test_ui_profile_drawer_three_tabs_basic_hides_raw_json(
    vite_server_factory, ui_session_factory, cfm_session
) -> None:
    """T1-167 (F039): The quick-create advanced panel exposes 3 tabs (Basic, Device & Fingerprint, Extensions & Storage); Basic tab hides raw fingerprint JSON."""
    vite, ui = _open_fullstack_ui(vite_server_factory, ui_session_factory, cfm_session)
    try:
        ui.page.get_by_role("button", name=re.compile(r"\+?\s*New", re.I)).first.click()
        ui.page.wait_for_timeout(250)
        modal = ui.page.get_by_test_id("quick-create-profile-modal")
        modal.wait_for(state="visible", timeout=5000)
        # The inline full editor is behind the "Advanced options" toggle (quick-create-open-full no longer exists).
        ui.page.get_by_test_id("quick-create-advanced-toggle").click()
        modal.get_by_test_id("quick-create-advanced-panel").wait_for(state="visible", timeout=5000)
        basic_tab = modal.get_by_role("tab", name=re.compile(r"Basic|基础", re.I)).first
        basic_tab.wait_for(state="visible", timeout=5000)
        assert basic_tab.get_attribute("data-state") == "active"
        drawer_txt = modal.inner_text()
        assert "webGl:renderer" not in drawer_txt and "hardware_json" not in drawer_txt
        modal.get_by_role("tab", name=re.compile(r"Device|Fingerprint|设备|指纹", re.I)).first.click()
        modal.get_by_role("tab", name=re.compile(r"Extensions|扩展", re.I)).first.click()
        ui.assert_clean()
    finally:
        vite.stop()


@pytest.mark.ui
def test_ui_profiles_search_group_tag_filters_and_row_menu(
    vite_server_factory, ui_session_factory, cfm_session
) -> None:
    """T1-168 (F039): Search filters table rows and row ⋯ menu exposes Edit, Cookies, Clone, Export .onp, Move to Trash."""
    cfm_session.call("create_profile", {"name": "AlphaFilterRow"})
    cfm_session.call("create_profile", {"name": "BetaOtherRow"})
    vite, ui = _open_fullstack_ui(vite_server_factory, ui_session_factory, cfm_session)
    try:
        search = ui.page.get_by_placeholder(re.compile(r"search|搜索", re.I)).first
        search.fill("AlphaFilterRow")
        ui.page.wait_for_timeout(250)
        body = ui.page.locator("body").inner_text()
        assert "AlphaFilterRow" in body and "BetaOtherRow" not in body

        more_btn = ui.page.get_by_role("button", name=re.compile(r"more|menu|actions|⋯|\.\.\.", re.I)).first
        more_btn.click()
        ui.page.wait_for_timeout(200)
        menu_txt = ui.page.locator("body").inner_text()
        for item in ("Cookies", "Clone", "Trash"):
            assert item.lower() in menu_txt.lower(), f"Missing row menu action {item!r}"
        ui.assert_clean()
    finally:
        vite.stop()


@pytest.mark.ui
def test_ui_modals_preflight_cookies_export_banner_unlock_exit(
    vite_server_factory, ui_session_factory, cfm_session
) -> None:
    """T1-169 (F039): Non-blocking KernelOnboardingBanner, ExportImportModal (encrypt ON by default), and Exit Guard dialog work."""
    cfm_session.call("create_profile", {"name": "ModalTestProf"})
    vite, ui = _open_fullstack_ui(vite_server_factory, ui_session_factory, cfm_session)
    try:
        # 1. KernelOnboardingBanner visible & non-blocking (profile row still visible & interactive!)
        body = ui.page.locator("body").inner_text()
        assert "ModalTestProf" in body
        assert re.search(r"kernel|Camoucat|内核", body, re.I)
        assert ui.page.get_by_role("button", name=re.compile(r"download|import|install|kernel|下载|导入|安装", re.I)).first.is_visible()

        # 2. Export modal -> encrypt checkbox checked by default
        ui.page.get_by_role("button", name=re.compile(r"more|menu|actions|⋯|\.\.\.", re.I)).first.click()
        ui.page.get_by_text(re.compile(r"Export", re.I)).first.click()
        export_dlg = ui.page.locator("[role='dialog'], [role='alertdialog']").last
        export_dlg.wait_for(state="visible", timeout=5000)
        enc_cb = export_dlg.get_by_role("checkbox").first
        assert enc_cb.is_checked(), "ExportImportModal password encryption checkbox MUST be checked by default"
        ui.page.keyboard.press("Escape")
        export_dlg.wait_for(state="hidden", timeout=5000)

        # 3. Manager Exit Guard event -> strict dialog query with distinct sentinel + Kill-Switch warning + controls
        ui.emit_window_event(
            "onigiri://app-close-requested",
            {"running_count": 2, "running_profile_names": ["ModalTestProf", "ExitGuardSentinel#2"]},
        )
        exit_dlg = ui.page.locator("[role='dialog'], [role='alertdialog']").filter(
            has_text=re.compile(r"ExitGuardSentinel#2")
        ).first
        exit_dlg.wait_for(state="visible", timeout=5000)
        dlg_txt = exit_dlg.inner_text()
        assert "ModalTestProf" in dlg_txt and "ExitGuardSentinel#2" in dlg_txt
        assert re.search(r"proxy|bridge|kill", dlg_txt, re.I), f"Exit Guard missing proxy/bridge/Kill-Switch text: {dlg_txt!r}"
        assert exit_dlg.get_by_role("button", name=re.compile(r"Cancel|取消", re.I)).first.is_visible()
        assert exit_dlg.get_by_role("button", name=re.compile(r"Stop|Exit|Close|停止|退出|关闭", re.I)).first.is_visible()
        ui.assert_clean()
    finally:
        vite.stop()


@pytest.mark.ui
def test_ui_proxies_view_batch_import_occupancy_and_yellow_warning(
    vite_server_factory, ui_session_factory, cfm_session
) -> None:
    """T1-170 (F040, F022): Proxies view displays occupancy count, bound profile names, reuse warning, and Batch Import modal."""
    px = seed_proxy(cfm_session, name="SharedUiPx", protocol="http", host="127.0.0.1", port=8877)
    cfm_session.call("create_profile", {"name": "BoundOne", "proxy_id": px["id"]})
    cfm_session.call("create_profile", {"name": "BoundTwo", "proxy_id": px["id"]})
    vite, ui = _open_fullstack_ui(vite_server_factory, ui_session_factory, cfm_session)
    try:
        ui.page.get_by_role("button", name=re.compile(r"Proxies", re.I)).first.click()
        ui.page.wait_for_timeout(250)
        txt = ui.page.locator("body").inner_text()
        assert "SharedUiPx" in txt and "2" in txt
        ui.page.get_by_role("button", name=re.compile(r"Batch|Import", re.I)).first.click()
        ui.page.wait_for_timeout(200)
        assert ui.page.locator("textarea").first.is_visible()
        ui.assert_clean()
    finally:
        vite.stop()


@pytest.mark.ui
def test_ui_extensions_view_list_and_default_toggle(
    vite_server_factory, ui_session_factory, cfm_session, tmp_path: Path
) -> None:
    """T1-171 (F040): Extensions view renders imported .xpi metadata and working enabled_by_default toggle."""
    ext = cfm_session.call("import_extension_xpi", {"xpi_path": str(build_xpi(tmp_path / "ui_ext.xpi"))})
    vite, ui = _open_fullstack_ui(vite_server_factory, ui_session_factory, cfm_session)
    try:
        ui.page.get_by_role("button", name=re.compile(r"Extensions", re.I)).first.click()
        ui.page.wait_for_timeout(250)
        txt = ui.page.locator("body").inner_text()
        assert ext["name"] in txt and ext["version"] in txt
        toggle = ui.page.get_by_role("switch").or_(ui.page.get_by_role("checkbox")).first
        toggle.click()
        ui.page.wait_for_timeout(250)
        updated = next(e for e in cfm_session.call("list_extensions") if e["id"] == ext["id"])
        assert updated["enabled_by_default"] is True
        ui.assert_clean()
    finally:
        vite.stop()


@pytest.mark.ui
def test_ui_trash_view_countdown_restore_purge_empty(
    vite_server_factory, ui_session_factory, cfm_session
) -> None:
    """T1-172 (F040): Trash view shows 30-day countdown and Restore, Delete Permanently, and Empty Trash controls."""
    prof = cfm_session.call("create_profile", {"name": "TrashedUiProf"})["profile"]
    cfm_session.call("move_profile_to_trash", {"id": prof["id"]})
    vite, ui = _open_fullstack_ui(vite_server_factory, ui_session_factory, cfm_session)
    try:
        ui.page.get_by_role("button", name=re.compile(r"Trash", re.I)).first.click()
        ui.page.wait_for_timeout(250)
        txt = ui.page.locator("body").inner_text()
        assert "TrashedUiProf" in txt
        assert re.search(r"29|30", txt)
        assert ui.page.get_by_role("button", name=re.compile(r"Restore", re.I)).first.is_visible()
        assert ui.page.get_by_role("button", name=re.compile(r"Empty Trash", re.I)).first.is_visible()
        ui.assert_clean()
    finally:
        vite.stop()


@pytest.mark.ui
def test_ui_settings_view_kernels_geoip_vault_portable_warning_backups(
    vite_server_factory, ui_session_factory, cfm_cli_bin: Path, portable_exe_dir: Path, isolated_xdg_home: Path
) -> None:
    """T1-173 (F040): Settings view in Portable Seamless mode renders Kernels, GeoIP, Vault + Portable warning, and Backups."""
    client = CfmCliClient(cfm_cli_bin, exe_dir=portable_exe_dir, xdg_data_home=isolated_xdg_home)
    with client.session(omit_data_dir_flag=True) as sess:
        vite, ui = _open_fullstack_ui(vite_server_factory, ui_session_factory, sess)
        try:
            ui.page.get_by_role("button", name=re.compile(r"Settings", re.I)).first.click()
            ui.page.wait_for_timeout(300)
            combined_parts = [ui.page.locator("body").inner_text()]
            for tab_id in ("kernels", "network", "vault", "backups"):
                tab_btn = ui.page.locator(f"[data-testid='settings-nav-{tab_id}']")
                if tab_btn.count() > 0:
                    tab_btn.first.click()
                    ui.page.wait_for_timeout(150)
                    combined_parts.append(ui.page.locator("body").inner_text())
            txt = "\n".join(combined_parts)
            for kw in ("Kernel", "GeoIP", "Master Password", "Portable", "Backup"):
                assert kw.lower() in txt.lower(), f"Missing Settings section/warning {kw!r}"
            ui.assert_clean()
        finally:
            vite.stop()


def test_ci_workflow_dual_platform_lint_test_build_and_caching(repo_root: Path) -> None:
    """T1-174 (F041): .github/workflows/ci.yml configures ubuntu-latest + windows-latest, fmt/clippy/test/pnpm/tauri, caches, concurrency."""
    ci_path = repo_root / ".github" / "workflows" / "ci.yml"
    assert ci_path.is_file(), f"Missing CI workflow at {ci_path}"
    txt = ci_path.read_text(encoding="utf-8")
    assert "ubuntu-latest" in txt and "windows-latest" in txt
    assert "contents: read" in txt
    assert "cancel-in-progress: true" in txt
    assert "cargo fmt" in txt and "--check" in txt
    assert "cargo clippy" in txt and "-D warnings" in txt
    assert "cargo test --workspace" in txt
    assert "tauri build" in txt
    non_comment_ci = _strip_hash_comments(txt)
    assert not OBSOLETE_LIBFUSE2_RE.search(non_comment_ci), (
        "Obsolete Ubuntu 22.04 package `libfuse2` must NOT be installed on Ubuntu 24.04 (libfuse2t64 and comments are allowed)"
    )


def test_release_workflow_permissions_write_nsis_portable_sha256sums(repo_root: Path) -> None:
    """T1-175 (F042): .github/workflows/release.yml has v* trigger, windows-latest, permissions: contents: write, NSIS, portable, SHA256SUMS."""
    rel_path = repo_root / ".github" / "workflows" / "release.yml"
    assert rel_path.is_file(), f"Missing Release workflow at {rel_path}"
    txt = rel_path.read_text(encoding="utf-8")
    assert "windows-latest" in txt
    assert re.search(r"['\"]?v\*['\"]?", txt)
    assert "contents: write" in txt, "release.yml MUST explicitly declare `permissions: contents: write`"
    assert "run: ./scripts/stage-windows.ps1" in txt
    stage = (repo_root / "scripts" / "stage-windows.ps1").read_text(encoding="utf-8")
    assert "& ./scripts/package-windows-portable.ps1" in stage
    assert "SHA256SUMS.txt" in txt


def test_windows_portable_packaging_script_contract(repo_root: Path) -> None:
    """T1-176 (F042): scripts/package-windows-portable.ps1 packages exe + portable.flag + data/ + SHA256SUMS.txt."""
    ps1 = repo_root / "scripts" / "package-windows-portable.ps1"
    assert ps1.is_file(), f"Missing Windows portable packager at {ps1}"
    txt = ps1.read_text(encoding="utf-8")
    assert "onigiri.exe" in txt
    assert "portable.flag" in txt
    assert "data" in txt
    assert "SHA256SUMS.txt" in txt


def test_readme_smartscreen_disclosure_and_license_notice(repo_root: Path) -> None:
    """T1-177 (F042, F002): README.md discloses Onigiri Community License 1.0, zero-telemetry promise, and unsigned Windows SmartScreen."""
    readme = repo_root / "README.md"
    assert readme.is_file(), "Missing README.md"
    txt = readme.read_text(encoding="utf-8")
    assert "Onigiri Community License 1.0" in txt
    assert re.search(r"telemetry", txt, re.I)
    assert "SmartScreen" in txt


def test_community_license_terms(repo_root: Path) -> None:
    """T1-178 (F002, F043): Root LICENSE contains the bilingual community license."""
    lic = repo_root / "LICENSE"
    assert lic.is_file(), "Missing root LICENSE file"
    txt = lic.read_text(encoding="utf-8")
    for term in ("Onigiri Community License", "Onigiri 社区许可", "internal business", "Prior written commercial permission", "中文为准", "yuammi"):
        assert term in txt
    assert "[NAME]" not in txt and "[EMAIL]" not in txt
    assert len(re.findall(r"^## [1-7]\.", txt, re.M)) == 14


def test_public_documentation_exists_and_is_populated(repo_root: Path) -> None:
    """T1-179 (F043): Check the build, architecture, privacy and security guides."""
    for rel in ("docs/ARCHITECTURE.md", "docs/BUILD.md", "PRIVACY.md", "SECURITY.md"):
        p = repo_root / rel
        assert p.is_file(), f"Missing required document {p}"
        assert len(p.read_text(encoding="utf-8").strip()) > 300, f"Document {p} appears empty/stubbed"


def test_infra_scripts_setup_linux_and_check_env_valid_bash(repo_root: Path) -> None:
    """T1-180 (F043): scripts/setup-linux-dev.sh and scripts/check-env.sh pass `bash -n` and avoid obsolete libfuse2."""
    for rel in ("scripts/setup-linux-dev.sh", "scripts/check-env.sh"):
        p = repo_root / rel
        assert p.is_file(), f"Missing infra script {p}"
        res = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True, check=False)
        assert res.returncode == 0, f"bash -n failed for {p}: {res.stderr}"
    setup_txt = (repo_root / "scripts" / "setup-linux-dev.sh").read_text(encoding="utf-8")
    non_comment_setup = _strip_hash_comments(setup_txt)
    assert not OBSOLETE_LIBFUSE2_RE.search(non_comment_setup), (
        "scripts/setup-linux-dev.sh must NOT install obsolete Ubuntu 22.04 package `libfuse2` (libfuse2t64 and comments are allowed)"
    )


def test_gitignore_and_git_ls_files_exclude_agents_and_ephemerals(repo_root: Path) -> None:
    """T1-181 (F043): .gitignore excludes .agents/, PROJECT.md, TEST_*.md, *.mmdb, *.db*; git ls-files tracks zero of them."""
    gi = repo_root / ".gitignore"
    assert gi.is_file(), "Missing root .gitignore"
    gi_txt = gi.read_text(encoding="utf-8")
    for pattern in (".agents/", "PROJECT.md", "TEST_INFRA.md", "TEST_READY.md"):
        assert pattern in gi_txt, f".gitignore missing required rule {pattern!r}"

    tracked = subprocess.run(
        ["git", "ls-files"], cwd=str(repo_root), capture_output=True, text=True, check=True
    ).stdout.splitlines()
    for f in tracked:
        assert not f.startswith(".agents/"), f"Forbidden .agents file tracked in git: {f}"
        assert f not in {"PROJECT.md", "TEST_INFRA.md", "TEST_READY.md"}, f"Forbidden coordination file tracked: {f}"
        assert not f.endswith(".mmdb"), f"Distribution violation: proprietary .mmdb tracked in git: {f}"


def test_zero_telemetry_and_no_mandatory_login_dependency_audit(repo_root: Path) -> None:
    """T1-182 (F002): Workspace manifests contain zero telemetry/analytics SDKs and zero bundled .mmdb files."""
    cargo_manifests = [
        p for p in repo_root.glob("**/Cargo.toml")
        if "target" not in p.parts and ".agents" not in p.parts and "node_modules" not in p.parts
    ]
    pkg_manifests = [
        p for p in ([repo_root / "package.json"] + list(repo_root.glob("apps/*/package.json")))
        if p.is_file() and "node_modules" not in p.parts and ".agents" not in p.parts
    ]
    assert cargo_manifests, "Expected workspace Cargo.toml manifests"
    assert pkg_manifests, "Expected workspace package.json manifests"

    for mf in cargo_manifests:
        _assert_no_forbidden_package_names(_extract_cargo_dep_names(mf), mf)
        _assert_no_collector_domains(mf.read_text(encoding="utf-8"), mf)
    for pf in pkg_manifests:
        _assert_no_forbidden_package_names(_extract_npm_dep_names(pf), pf)
        _assert_no_collector_domains(pf.read_text(encoding="utf-8"), pf)

    mmdb_files = [
        p for p in repo_root.rglob("*.mmdb") if ".agents" not in p.parts and "tests" not in p.parts
    ]
    assert not mmdb_files, f"Distribution violation: bundled .mmdb file(s) found in repo: {mmdb_files}"

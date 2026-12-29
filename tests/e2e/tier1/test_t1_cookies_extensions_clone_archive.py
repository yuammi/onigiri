"""Tier 1 Module 1.6: Native Firefox Cookies v17, .xpi Extensions, Profile Clone, .onp Archives & cfm-cli/IPC.

Tests T1-129 through T1-156 (28 tests) covering F032-F036.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from fixtures.rfc6238_vectors import verify_live_totp_code
from fixtures.sample_cookies import (
    FUTURE_EXPIRY_SEC,
    cookie_editor_json_payload,
    host_normalization_and_container_json_payload,
    netscape_cookies_payload,
    playwright_json_payload,
)
from harness.cli_client import CfmCliClient
from harness.fs_sqlite import (
    assert_no_plaintext_secrets,
    build_firefox_cookies_db,
    build_xpi,
    inspect_firefox_cookies_db,
    parse_cfmp,
    query_manager_db,
)
from harness.scenarios import (
    browser_data_dir,
    extract_totp_entries,
    launch_and_capture,
    seed_active_kernel,
    seed_proxy,
)

pytestmark = pytest.mark.tier1


def test_clear_on_exit_only_runs_for_the_closed_opted_in_profile(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    seed_active_kernel(cfm_session, tmp_path)
    clear = cfm_session.call(
        "create_profile", {"name": "Clear", "clear_on_exit": {"cookies": True}}
    )["profile"]["id"]
    keep = cfm_session.call("create_profile", {"name": "Keep"})["profile"]["id"]

    def cookies(profile_id):
        db = browser_data_dir(isolated_data_root, profile_id) / "cookies.sqlite"
        return inspect_firefox_cookies_db(db).rows

    for profile_id in (clear, keep):
        cfm_session.call(
            "import_profile_cookies",
            {"profile_id": profile_id, "format": "json", "mode": "merge", "content": cookie_editor_json_payload()},
        )
        # Offline cookie operations must never trigger browser exit cleanup.
        assert cookies(profile_id)
        launch_and_capture(cfm_session, isolated_data_root, profile_id, force_ignore_warnings=True)

    try:
        assert cookies(clear)
        cfm_session.call("stop_profile", {"id": clear})
        assert not cookies(clear)
        assert cookies(keep)
    finally:
        cfm_session.call("stop_profile", {"id": keep})
    assert cookies(keep)


def test_cookies_creates_v17_moz_cookies_schema_from_scratch(cfm_session, isolated_data_root: Path) -> None:
    """T1-129 (F032): Importing cookies into a brand-new profile creates Firefox v17 moz_cookies WAL DB without dropped cols."""
    prof = cfm_session.call("create_profile", {"name": "CookiesV17"})["profile"]
    cfm_session.call(
        "import_profile_cookies",
        {"profile_id": prof["id"], "format": "json", "mode": "merge", "content": cookie_editor_json_payload()},
    )
    snap = inspect_firefox_cookies_db(browser_data_dir(isolated_data_root, prof["id"]) / "cookies.sqlite")
    assert snap.user_version == 17
    assert snap.journal_mode == "wal"
    cols = set(snap.columns)
    assert {"originAttributes", "updateTime", "schemeMap", "isPartitionedAttributeSet"} <= cols
    assert "baseDomain" not in cols
    assert "rawSameSite" not in cols


def test_cookies_import_json_cookie_editor_and_playwright_schemas(cfm_session, isolated_data_root: Path) -> None:
    """T1-130 (F032): Mixed Cookie-Editor & Playwright JSON imports map expiry(ms), updateTime(us), and sameSite(0/1/2/256)."""
    prof = cfm_session.call("create_profile", {"name": "MixedJson"})["profile"]
    combined = json.loads(cookie_editor_json_payload()) + json.loads(playwright_json_payload())
    stats = cfm_session.call(
        "import_profile_cookies",
        {"profile_id": prof["id"], "format": "json", "mode": "merge", "content": json.dumps(combined)},
    )
    assert stats["added"] == len(combined) and stats["updated"] == 0

    snap = inspect_firefox_cookies_db(browser_data_dir(isolated_data_root, prof["id"]) / "cookies.sqlite")
    sid = snap.by_name("SID")
    assert sid is not None
    assert sid["expiry"] > 1_700_000_000_000  # milliseconds
    assert sid["creationTime"] > 1_700_000_000_000_000  # microseconds
    assert sid["updateTime"] > 1_700_000_000_000_000  # microseconds
    assert sid["sameSite"] == 0
    assert snap.by_name("ACCOUNT_CHOOSER")["sameSite"] == 1
    assert snap.by_name("PREF_STRICT")["sameSite"] == 2
    assert snap.by_name("UNSET_SS")["sameSite"] == 256
    assert snap.by_name("PW_SESSION_ID")["value"] == "pw_val_98765"


def test_cookies_import_netscape_format_with_comments_and_httponly(cfm_session, isolated_data_root: Path) -> None:
    """T1-131 (F032): Netscape cookies.txt parses comments, #HttpOnly_, secure, and subdomain/host-only flags."""
    prof = cfm_session.call("create_profile", {"name": "NetscapeImport"})["profile"]
    stats = cfm_session.call(
        "import_profile_cookies",
        {"profile_id": prof["id"], "format": "netscape", "mode": "merge", "content": netscape_cookies_payload()},
    )
    assert stats["added"] == 3
    snap = inspect_firefox_cookies_db(browser_data_dir(isolated_data_root, prof["id"]) / "cookies.sqlite")
    ns_sid = snap.by_name("NETSCAPE_SID")
    ns_host = snap.by_name("NETSCAPE_HOST")
    assert ns_sid["host"] == ".google.com" and ns_sid["isHttpOnly"] == 1 and ns_sid["isSecure"] == 1
    assert ns_host["host"] == "accounts.google.com" and ns_host["isHttpOnly"] == 0 and ns_host["isSecure"] == 1


def test_cookies_import_merge_updates_matching_keeps_others(cfm_session, isolated_data_root: Path) -> None:
    """T1-132 (F032): Merge mode updates colliding cookies, inserts new ones, and preserves untouched rows."""
    prof = cfm_session.call("create_profile", {"name": "MergeCookies"})["profile"]
    seed = json.dumps(
        [
            {"name": "A", "value": "1", "domain": ".ex.com", "path": "/", "expirationDate": FUTURE_EXPIRY_SEC},
            {"name": "B", "value": "2", "domain": ".ex.com", "path": "/", "expirationDate": FUTURE_EXPIRY_SEC},
        ]
    )
    cfm_session.call("import_profile_cookies", {"profile_id": prof["id"], "format": "json", "mode": "merge", "content": seed})

    patch = json.dumps(
        [
            {"name": "B", "value": "22", "domain": ".ex.com", "path": "/", "expirationDate": FUTURE_EXPIRY_SEC},
            {"name": "C", "value": "3", "domain": ".ex.com", "path": "/", "expirationDate": FUTURE_EXPIRY_SEC},
        ]
    )
    stats = cfm_session.call("import_profile_cookies", {"profile_id": prof["id"], "format": "json", "mode": "merge", "content": patch})
    assert stats["added"] == 1 and stats["updated"] == 1

    snap = inspect_firefox_cookies_db(browser_data_dir(isolated_data_root, prof["id"]) / "cookies.sqlite")
    kv = {r["name"]: r["value"] for r in snap.rows}
    assert kv == {"A": "1", "B": "22", "C": "3"}


def test_cookies_import_replace_clears_existing_rows(cfm_session, isolated_data_root: Path) -> None:
    """T1-133 (F032): Replace mode atomically clears prior rows leaving only the new batch."""
    prof = cfm_session.call("create_profile", {"name": "ReplaceCookies"})["profile"]
    seed = json.dumps(
        [
            {"name": "A", "value": "1", "domain": ".ex.com", "path": "/", "expirationDate": FUTURE_EXPIRY_SEC},
            {"name": "B", "value": "2", "domain": ".ex.com", "path": "/", "expirationDate": FUTURE_EXPIRY_SEC},
        ]
    )
    cfm_session.call("import_profile_cookies", {"profile_id": prof["id"], "format": "json", "mode": "merge", "content": seed})
    repl = json.dumps([{"name": "C", "value": "3", "domain": ".ex.com", "path": "/", "expirationDate": FUTURE_EXPIRY_SEC}])
    cfm_session.call("import_profile_cookies", {"profile_id": prof["id"], "format": "json", "mode": "replace", "content": repl})

    snap = inspect_firefox_cookies_db(browser_data_dir(isolated_data_root, prof["id"]) / "cookies.sqlite")
    assert {r["name"]: r["value"] for r in snap.rows} == {"C": "3"}


def test_cookies_export_json_round_trip_preserves_attributes(cfm_session, isolated_data_root: Path) -> None:
    """T1-134 (F032): Export JSON from Profile 1 and import into Profile 2 preserves all attributes verbatim."""
    p1 = cfm_session.call("create_profile", {"name": "ExportSrc"})["profile"]
    p2 = cfm_session.call("create_profile", {"name": "ExportDst"})["profile"]
    cfm_session.call(
        "import_profile_cookies",
        {"profile_id": p1["id"], "format": "json", "mode": "replace", "content": cookie_editor_json_payload()},
    )
    exported = cfm_session.call("export_profile_cookies", {"profile_id": p1["id"], "format": "json"})
    cfm_session.call(
        "import_profile_cookies",
        {"profile_id": p2["id"], "format": "json", "mode": "replace", "content": exported},
    )
    s1 = inspect_firefox_cookies_db(browser_data_dir(isolated_data_root, p1["id"]) / "cookies.sqlite")
    s2 = inspect_firefox_cookies_db(browser_data_dir(isolated_data_root, p2["id"]) / "cookies.sqlite")
    assert len(s1.rows) == 4, f"Expected 4 imported cookies in source DB, got {len(s1.rows)}"

    def _norm(rows: list[dict]) -> list[tuple]:
        return sorted(
            (r["name"], r["value"], r["host"], r["path"], r["isSecure"], r["isHttpOnly"], r["sameSite"], r["originAttributes"])
            for r in rows
        )

    assert _norm(s1.rows) == _norm(s2.rows)


def test_cookies_export_netscape_round_trip(cfm_session, isolated_data_root: Path) -> None:
    """T1-135 (F032): Export Netscape emits standard header, #HttpOnly_ prefix, 7 tab columns, and re-imports cleanly."""
    p1 = cfm_session.call("create_profile", {"name": "NsSrc"})["profile"]
    p2 = cfm_session.call("create_profile", {"name": "NsDst"})["profile"]
    cfm_session.call(
        "import_profile_cookies",
        {"profile_id": p1["id"], "format": "netscape", "mode": "replace", "content": netscape_cookies_payload()},
    )
    exported = cfm_session.call("export_profile_cookies", {"profile_id": p1["id"], "format": "netscape"})
    assert exported.startswith("# Netscape HTTP Cookie File")
    assert "#HttpOnly_" in exported
    data_lines = [ln for ln in exported.splitlines() if ln.strip() and (not ln.startswith("#") or ln.startswith("#HttpOnly_"))]
    assert len(data_lines) == 3
    for ln in data_lines:
        assert len(ln.split("\t")) == 7

    cfm_session.call("import_profile_cookies", {"profile_id": p2["id"], "format": "netscape", "mode": "replace", "content": exported})
    s2 = inspect_firefox_cookies_db(browser_data_dir(isolated_data_root, p2["id"]) / "cookies.sqlite")
    assert {r["name"] for r in s2.rows} == {"NETSCAPE_SID", "NETSCAPE_HOST", "PLAIN_COOKIE"}


def test_cookies_domain_and_host_only_normalization_and_origin_attributes(cfm_session, isolated_data_root: Path) -> None:
    """T1-136 (F032): Domain vs hostOnly/IPv4/localhost dot normalization and container originAttributes preserved."""
    prof = cfm_session.call("create_profile", {"name": "HostNorm"})["profile"]
    cfm_session.call(
        "import_profile_cookies",
        {
            "profile_id": prof["id"],
            "format": "json",
            "mode": "replace",
            "content": host_normalization_and_container_json_payload(),
        },
    )
    snap = inspect_firefox_cookies_db(browser_data_dir(isolated_data_root, prof["id"]) / "cookies.sqlite")
    assert snap.by_name("SUB_COOKIE")["host"] == ".sub.example.com"
    assert snap.by_name("HOST_ONLY")["host"] == "exact.example.com"
    assert snap.by_name("IPV4_COOKIE")["host"] == "127.0.0.1"
    assert snap.by_name("LOCALHOST_COOKIE")["host"] == "localhost"
    assert snap.by_name("SUB_COOKIE")["originAttributes"] == ""
    assert snap.by_name("CONTAINER_COOKIE")["originAttributes"] == "^userContextId=1"


def test_cookies_clean_bak_removed_after_successful_commit(cfm_session, isolated_data_root: Path) -> None:
    """T1-137 (F032): Transient cookies.sqlite.bak is deleted cleanly after a successful commit."""
    prof = cfm_session.call("create_profile", {"name": "CleanBak"})["profile"]
    db_file = browser_data_dir(isolated_data_root, prof["id"]) / "cookies.sqlite"
    build_firefox_cookies_db(db_file, version=17, rows=[{"host": ".seed.com", "name": "INIT", "value": "0"}])

    cfm_session.call(
        "import_profile_cookies",
        {"profile_id": prof["id"], "format": "json", "mode": "merge", "content": cookie_editor_json_payload()},
    )
    snap = inspect_firefox_cookies_db(db_file)
    assert snap.bak_exists is False


def test_extension_import_mv3_xpi_with_gecko_id_and_icon(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-138 (F033): MV3 .xpi extracts to extensions/<uuid>/ with addon_id, name, version, and relative icon path."""
    xpi = build_xpi(
        tmp_path / "mv3.xpi",
        manifest={
            "manifest_version": 3,
            "name": "MV3 Extension",
            "version": "2.4.1",
            "browser_specific_settings": {"gecko": {"id": "mv3-addon@camoufox.test"}},
        },
        include_icon=True,
    )
    rec = cfm_session.call("import_extension_xpi", {"xpi_path": str(xpi)})
    assert rec["addon_id"] == "mv3-addon@camoufox.test"
    assert rec["name"] == "MV3 Extension"
    assert rec["version"] == "2.4.1"
    assert not rec["dir_rel_path"].startswith("/")
    assert rec["icon_rel_path"] and not rec["icon_rel_path"].startswith("/")
    assert (isolated_data_root / rec["dir_rel_path"] / "manifest.json").is_file()


def test_extension_import_mv2_xpi_with_applications_gecko_id(cfm_session, tmp_path: Path) -> None:
    """T1-139 (F033): MV2 .xpi using applications.gecko.id GUID parses verbatim."""
    guid = "{12345678-1234-4123-8123-1234567890ab}"
    xpi = build_xpi(
        tmp_path / "mv2.xpi",
        manifest={"manifest_version": 2, "name": "MV2 Legacy", "version": "1.0.0", "applications": {"gecko": {"id": guid}}},
    )
    rec = cfm_session.call("import_extension_xpi", {"xpi_path": str(xpi)})
    assert rec["addon_id"] == guid
    assert any(e["id"] == rec["id"] and e["addon_id"] == guid for e in cfm_session.call("list_extensions"))


def test_extension_import_resolves_msg_i18n_name_from_locales(cfm_session, tmp_path: Path) -> None:
    """T1-140 (F033): __MSG_extName__ resolves case-insensitively from _locales/en/messages.json."""
    xpi = build_xpi(
        tmp_path / "i18n.xpi",
        manifest={
            "manifest_version": 3,
            "name": "__MSG_extName__",
            "version": "1.1.0",
            "default_locale": "en",
            "browser_specific_settings": {"gecko": {"id": "i18n@camoufox.test"}},
        },
        locales={"en": {"extname": {"message": "Localized Helper"}}},
    )
    rec = cfm_session.call("import_extension_xpi", {"xpi_path": str(xpi)})
    assert rec["name"] == "Localized Helper"


def test_extension_set_default_auto_binds_and_mounts_on_launch(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-141 (F033): Global default extension auto-mounts into CAMOU_CONFIG.addons for newly created profiles."""
    seed_active_kernel(cfm_session, tmp_path)
    xpi = build_xpi(tmp_path / "def.xpi")
    ext = cfm_session.call("import_extension_xpi", {"xpi_path": str(xpi)})
    cfm_session.call("set_extension_default", {"id": ext["id"], "enabled": True})

    prof = cfm_session.call("create_profile", {"name": "AutoExtProf"})["profile"]
    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        addons = [Path(a).resolve() for a in cap["camou_config"]["parsed"].get("addons", [])]
        assert (isolated_data_root / ext["dir_rel_path"]).resolve() in addons
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_extension_per_profile_binding_and_ubo_toggle_in_camou_config(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-142 (F033): set_profile_extensions mounts selected .xpi + uBO and excludes unselected .xpi."""
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43")
    e1 = cfm_session.call("import_extension_xpi", {"xpi_path": str(build_xpi(tmp_path / "e1.xpi", manifest={"manifest_version": 3, "name": "Ext1", "version": "1.0", "browser_specific_settings": {"gecko": {"id": "e1@t.dev"}}}))})
    e2 = cfm_session.call("import_extension_xpi", {"xpi_path": str(build_xpi(tmp_path / "e2.xpi", manifest={"manifest_version": 3, "name": "Ext2", "version": "1.0", "browser_specific_settings": {"gecko": {"id": "e2@t.dev"}}}))})
    prof = cfm_session.call("create_profile", {"name": "BoundExt"})["profile"]
    cfm_session.call("set_profile_extensions", {"profile_id": prof["id"], "extension_ids": [e1["id"]], "ubo_enabled": True})

    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        addons = [Path(a).resolve() for a in cap["camou_config"]["parsed"].get("addons", [])]
        assert (isolated_data_root / e1["dir_rel_path"]).resolve() in addons
        assert (isolated_data_root / e2["dir_rel_path"]).resolve() not in addons
        assert (isolated_data_root / "kernels" / "camoufox-159.0-beta.43" / "addons" / "UBO").resolve() in addons
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_extension_delete_removes_unpacked_dir_and_bindings(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-143 (F033): delete_extension deletes unpacked dir, DB row, and cascades profile_extensions bindings."""
    ext = cfm_session.call("import_extension_xpi", {"xpi_path": str(build_xpi(tmp_path / "del.xpi"))})
    prof = cfm_session.call("create_profile", {"name": "DelExtProf"})["profile"]
    cfm_session.call("set_profile_extensions", {"profile_id": prof["id"], "extension_ids": [ext["id"]], "ubo_enabled": True})

    ext_dir = isolated_data_root / ext["dir_rel_path"]
    assert ext_dir.is_dir()
    cfm_session.call("delete_extension", {"id": ext["id"]})
    assert not ext_dir.exists()
    assert all(e["id"] != ext["id"] for e in cfm_session.call("list_extensions"))
    assert query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT COUNT(*) FROM profile_extensions WHERE extension_id = ?", (ext["id"],))[0][0] == 0


def test_profile_clone_guarantees_distinct_preset_and_hardware(cfm_session) -> None:
    """T1-144 (F034): clone_profile preserves group/notes/urls while guaranteeing a brand-new distinct preset & hardware."""
    grp = cfm_session.call("upsert_group", {"name": "CloneGrp"})
    src = cfm_session.call(
        "create_profile",
        {"name": "SourceProf", "group_id": grp["id"], "notes": "Clone notes", "startup_urls": ["https://mail.google.com"]},
    )["profile"]
    src_detail = cfm_session.call("get_profile_detail", {"id": src["id"]})

    cloned = cfm_session.call(
        "clone_profile",
        {
            "id": src["id"],
            "opts": {"new_name": "Clone #1", "copy_cookies": False, "copy_proxy": False, "copy_extensions": False},
        },
    )["profile"]
    clone_detail = cfm_session.call("get_profile_detail", {"id": cloned["id"]})
    assert cloned["id"] != src["id"]
    assert clone_detail["fingerprint"]["preset_id"] != src_detail["fingerprint"]["preset_id"]
    assert clone_detail["fingerprint"]["hardware"] != src_detail["fingerprint"]["hardware"]
    cp = clone_detail["profile"]
    assert cp["group_id"] == grp["id"] and cp["notes"] == "Clone notes" and cp["startup_urls"] == ["https://mail.google.com"]


def test_profile_clone_copies_proxy_extensions_and_cookies_when_enabled(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-145 (F034): clone_profile with all copy flags true copies proxy, extensions, cookies, AND still changes preset_id."""
    px = seed_proxy(cfm_session, name="ClonePx", protocol="http", host="127.0.0.1", port=8890)
    ext = cfm_session.call("import_extension_xpi", {"xpi_path": str(build_xpi(tmp_path / "cl.xpi"))})
    src = cfm_session.call("create_profile", {"name": "CopyAllSrc", "proxy_id": px["id"]})["profile"]
    cfm_session.call("set_profile_extensions", {"profile_id": src["id"], "extension_ids": [ext["id"]], "ubo_enabled": True})
    cfm_session.call("import_profile_cookies", {"profile_id": src["id"], "format": "json", "mode": "replace", "content": cookie_editor_json_payload()})
    src_d = cfm_session.call("get_profile_detail", {"id": src["id"]})

    clone = cfm_session.call(
        "clone_profile",
        {"id": src["id"], "opts": {"new_name": "CopyAllDst", "copy_cookies": True, "copy_proxy": True, "copy_extensions": True}},
    )["profile"]
    dst_d = cfm_session.call("get_profile_detail", {"id": clone["id"]})
    assert dst_d["fingerprint"]["preset_id"] != src_d["fingerprint"]["preset_id"]
    assert dst_d["profile"]["proxy_id"] == px["id"]
    assert ext["id"] in dst_d["extension_ids"]
    snap = inspect_firefox_cookies_db(browser_data_dir(isolated_data_root, clone["id"]) / "cookies.sqlite")
    assert snap.by_name("SID") is not None


def test_profile_clone_respects_copy_flags_false(cfm_session, isolated_data_root: Path, tmp_path: Path) -> None:
    """T1-146 (F034): clone_profile with copy flags false leaves proxy null, zero custom extensions, and no copied cookies."""
    px = seed_proxy(cfm_session, name="NoCopyPx", protocol="http", host="127.0.0.1", port=8891)
    ext = cfm_session.call("import_extension_xpi", {"xpi_path": str(build_xpi(tmp_path / "nocl.xpi"))})
    src = cfm_session.call("create_profile", {"name": "NoCopySrc", "proxy_id": px["id"]})["profile"]
    cfm_session.call("set_profile_extensions", {"profile_id": src["id"], "extension_ids": [ext["id"]], "ubo_enabled": True})
    cfm_session.call("import_profile_cookies", {"profile_id": src["id"], "format": "json", "mode": "replace", "content": cookie_editor_json_payload()})

    clone = cfm_session.call(
        "clone_profile",
        {"id": src["id"], "opts": {"new_name": "NoCopyDst", "copy_cookies": False, "copy_proxy": False, "copy_extensions": False}},
    )["profile"]
    dst_d = cfm_session.call("get_profile_detail", {"id": clone["id"]})
    assert dst_d["profile"]["proxy_id"] is None
    assert dst_d["extension_ids"] == []
    assert not (browser_data_dir(isolated_data_root, clone["id"]) / "cookies.sqlite").exists()


def test_cfmp_export_plaintext_framing_and_excludes_lock_files(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-147 (F035): Plaintext .onp starts with ONIP\\x02\\x00, includes manifest & browser_data, excludes lock files."""
    prof = cfm_session.call("create_profile", {"name": "PlainCfmp"})["profile"]
    bdir = browser_data_dir(isolated_data_root, prof["id"])
    (bdir / "sentinel.txt").write_text("cfmp-plain-ok", encoding="utf-8")
    for lock_name in ("parent.lock", ".parentlock", "lock"):
        (bdir / lock_name).write_text("stale", encoding="utf-8")
    cfm_session.call("import_profile_cookies", {"profile_id": prof["id"], "format": "json", "mode": "merge", "content": cookie_editor_json_payload()})

    dest = tmp_path / "plain.onp"
    cfm_session.call(
        "export_profile_archive",
        {"profile_id": prof["id"], "dest_path": str(dest), "password": None, "opts": {"include_accounts": False}},
    )
    parsed = parse_cfmp(dest)
    assert parsed.magic == b"ONIP\x02" and parsed.mode == 0x00
    assert parsed.manifest is not None
    assert any(e.endswith("browser_data/sentinel.txt") for e in parsed.zip_entries)
    assert any(e.endswith("browser_data/cookies.sqlite") for e in parsed.zip_entries)
    for bad in ("parent.lock", ".parentlock", "/lock"):
        assert not any(e.endswith(bad) or e == "lock" for e in parsed.zip_entries)


def test_cfmp_import_plaintext_restores_all_data_with_fresh_uuids(
    cfm_cli_bin: Path, isolated_xdg_home: Path, tmp_path: Path
) -> None:
    """T1-148 (F035): Importing plaintext .onp into clean root creates fresh UUID and restores hardware, cookies, files, notes."""
    root1, root2 = tmp_path / "r1", tmp_path / "r2"
    c1 = CfmCliClient(cfm_cli_bin, data_dir=root1, xdg_data_home=isolated_xdg_home)
    c2 = CfmCliClient(cfm_cli_bin, data_dir=root2, xdg_data_home=isolated_xdg_home)

    archive_path = tmp_path / "export_plain.onp"
    with c1.session() as s1:
        prof = s1.call("create_profile", {"name": "ExportMe", "clear_on_exit": {"history": True}, "notes": "Note-148", "startup_urls": ["https://a.test"]})["profile"]
        (browser_data_dir(root1, prof["id"]) / "sentinel.txt").write_text("hello-148", encoding="utf-8")
        s1.call("import_profile_cookies", {"profile_id": prof["id"], "format": "json", "mode": "merge", "content": cookie_editor_json_payload()})
        hw1 = s1.call("get_profile_detail", {"id": prof["id"]})["fingerprint"]["hardware"]
        s1.call("export_profile_archive", {"profile_id": prof["id"], "dest_path": str(archive_path), "password": None, "opts": {"include_accounts": False}})

    with c2.session() as s2:
        imp = s2.call("import_profile_archive", {"src_path": str(archive_path), "password": None})["profile"]
        assert imp["id"] != prof["id"]
        d2 = s2.call("get_profile_detail", {"id": imp["id"]})
        assert d2["fingerprint"]["hardware"] == hw1
        p2 = d2["profile"]
        assert p2["clear_on_exit"] == {"history": True, "cache": False, "cookies": False}
        assert p2["notes"] == "Note-148" and p2["startup_urls"] == ["https://a.test"]
        assert (browser_data_dir(root2, imp["id"]) / "sentinel.txt").read_text(encoding="utf-8") == "hello-148"
        assert inspect_firefox_cookies_db(browser_data_dir(root2, imp["id"]) / "cookies.sqlite").by_name("SID") is not None


def test_cfmp_export_encrypted_framing_and_zero_plaintext_leak(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-149 (F035): Encrypted .onp uses ONIP\\x02\\x01 + Argon2id(65536,3,4) + 64 KiB chunks and a 19B stream nonce with zero plaintext leaks."""
    prof = cfm_session.call("create_profile", {"name": "EncCfmpProf"})["profile"]
    note_canary = "CFMP_ENC_NOTE_CANARY_149"
    file_canary = "CFMP_ENC_FILE_CANARY_149"
    (browser_data_dir(isolated_data_root, prof["id"]) / "sentinel.txt").write_text(file_canary, encoding="utf-8")
    cfm_session.call(
        "upsert_profile_account",
        {"profile_id": prof["id"], "service_label": "Google", "username_or_email": "enc149@ex.com", "secret_notes": note_canary},
    )
    dest = tmp_path / "enc.onp"
    cfm_session.call(
        "export_profile_archive",
        {"profile_id": prof["id"], "dest_path": str(dest), "password": "Archive-Password-2026!", "opts": {"include_accounts": True}},
    )
    parsed = parse_cfmp(dest)
    assert parsed.magic == b"ONIP\x02" and parsed.mode == 0x01
    assert (parsed.argon2_m_kib, parsed.argon2_t, parsed.argon2_p) == (65536, 3, 4)
    assert parsed.salt is not None and len(parsed.salt) == 16
    assert parsed.chunk_size == 64 * 1024
    assert parsed.nonce is not None and len(parsed.nonce) == 19
    assert_no_plaintext_secrets([dest], ["manifest.json", note_canary, file_canary, "enc149@ex.com"])


def test_cfmp_import_encrypted_round_trip_cross_data_root(
    cfm_cli_bin: Path, isolated_xdg_home: Path, tmp_path: Path
) -> None:
    """T1-150 (F035): Encrypted .onp round-trips profile, fingerprint, browser_data, and re-encrypted accounts across roots."""
    root1, root2 = tmp_path / "m1", tmp_path / "m2"
    c1 = CfmCliClient(cfm_cli_bin, data_dir=root1, xdg_data_home=isolated_xdg_home)
    c2 = CfmCliClient(cfm_cli_bin, data_dir=root2, xdg_data_home=isolated_xdg_home)
    archive = tmp_path / "cross.onp"

    with c1.session() as s1:
        p1 = s1.call("create_profile", {"name": "CrossMachine"})["profile"]
        (browser_data_dir(root1, p1["id"]) / "sentinel.txt").write_text("cross-ok", encoding="utf-8")
        s1.call(
            "upsert_profile_account",
            {
                "profile_id": p1["id"],
                "service_label": "Google",
                "username_or_email": "cm@ex.com",
                "secret_notes": "cross-secret-note",
                "totp_secret": "JBSWY3DPEHPK3PXP",
            },
        )
        s1.call("export_profile_archive", {"profile_id": p1["id"], "dest_path": str(archive), "password": "Archive-Password-2026!", "opts": {"include_accounts": True}})

    with c2.session() as s2:
        p2 = s2.call("import_profile_archive", {"src_path": str(archive), "password": "Archive-Password-2026!"})["profile"]
        assert p2["id"] != p1["id"]
        assert (browser_data_dir(root2, p2["id"]) / "sentinel.txt").read_text(encoding="utf-8") == "cross-ok"
        accs = s2.call("list_profile_accounts", {"profile_id": p2["id"]})
        assert len(accs) == 1
        assert s2.call("reveal_account_secret_notes", {"account_id": accs[0]["id"]}) == "cross-secret-note"
        now = int(time.time())
        codes = s2.call("get_profile_totp_codes", {"profile_ids": [p2["id"]]})
        entries = extract_totp_entries(codes, p2["id"])
        assert len(entries) >= 1, f"Expected live TOTP entry after encrypted .onp import, got {codes!r}"
        assert verify_live_totp_code(
            entries[0]["code"], "JBSWY3DPEHPK3PXP", int(entries[0]["remaining_seconds"]), now=now
        )


def test_cfm_cli_oneshot_exec_envelope_and_exit_codes(cfm_cli: CfmCliClient) -> None:
    """T1-151 (F036): One-shot exec exits 0 with {ok:true,data} on success and 1 with {ok:false,error} on failure."""
    r_ok = cfm_cli.exec_raw("get_app_bootstrap")
    assert r_ok.ok is True and r_ok.exit_code == 0 and isinstance(r_ok.data, dict)

    r_err = cfm_cli.exec_raw("get_profile_detail", {"id": "00000000-0000-4000-8000-000000000151"})
    assert r_err.ok is False and r_err.exit_code == 1 and r_err.error is not None
    assert r_err.error.code == "PROFILE_NOT_FOUND"


def test_cfm_cli_session_json_lines_stateful_lifecycle(
    cfm_cli: CfmCliClient, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-152 (F036): JSON-Lines session preserves unlocked vault & running browser across 5 correlated requests and exits 0 on EOF."""
    with cfm_cli.session() as setup:
        seed_active_kernel(setup, tmp_path)
        setup.call("enable_master_password", {"password": "SessPass#152"})

    sess = cfm_cli.session()
    sess.start()
    try:
        sess.call("unlock_vault", {"password": "SessPass#152"})
        prof = sess.call("create_profile", {"name": "SessProf"})["profile"]
        launch_and_capture(sess, isolated_data_root, prof["id"])
        events = sess.poll_events()
        assert isinstance(events, list)
        sess.call("stop_profile", {"id": prof["id"]})
    finally:
        rc = sess.close()
    assert rc == 0


def test_get_running_profile_ids_and_shutdown_all_running_profiles(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-153 (F036, F030): shutdown_all_running_profiles terminates all active browsers and releases leases."""
    seed_active_kernel(cfm_session, tmp_path)
    p1 = cfm_session.call("create_profile", {"name": "Run1"})["profile"]
    p2 = cfm_session.call("create_profile", {"name": "Run2"})["profile"]
    launch_and_capture(cfm_session, isolated_data_root, p1["id"])
    launch_and_capture(cfm_session, isolated_data_root, p2["id"])

    assert set(cfm_session.call("get_running_profile_ids")) == {p1["id"], p2["id"]}
    cfm_session.call("shutdown_all_running_profiles")
    assert cfm_session.call("get_running_profile_ids") == []
    assert query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT COUNT(*) FROM profile_leases")[0][0] == 0


def test_settings_get_and_update_all_supported_keys(cfm_cli: CfmCliClient) -> None:
    """T1-154 (F036, F040): update_settings persists language, theme, strict_proxy_mode, idle_lock_minutes, kernel_mirror_url."""
    patch = {
        "language": "zh-CN",
        "theme": "dark",
        "strict_proxy_mode": True,
        "idle_lock_minutes": 15,
        "kernel_mirror_url": "http://127.0.0.1:9999/mirror",
    }
    cfm_cli.exec("update_settings", {"patch": patch})
    st = cfm_cli.exec("get_settings")
    for k, v in patch.items():
        assert st[k] == v, f"Setting {k!r} did not persist: got {st.get(k)!r}"


def test_app_bootstrap_returns_complete_initial_counts_and_state(
    cfm_session, tmp_path: Path
) -> None:
    """T1-155 (F036): get_app_bootstrap returns brand, mode, data_root, vault_status, active_kernel, settings, and counts."""
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43")
    cfm_session.call("upsert_group", {"name": "BootGrp"})
    seed_proxy(cfm_session, name="BootPx", protocol="http", host="127.0.0.1", port=8888)
    cfm_session.call("import_extension_xpi", {"xpi_path": str(build_xpi(tmp_path / "boot.xpi"))})
    cfm_session.call("create_profile", {"name": "BootActive"})
    p_tr = cfm_session.call("create_profile", {"name": "BootTrashed"})["profile"]
    cfm_session.call("move_profile_to_trash", {"id": p_tr["id"]})

    boot = cfm_session.call("get_app_bootstrap")
    for key in ("brand", "runtime_mode", "data_root", "vault_status", "active_kernel", "settings"):
        assert key in boot and boot[key] is not None
    counts = boot["counts"]
    assert counts["profiles"] == 1
    assert counts["trash_profiles"] == 1
    assert counts["proxies"] == 1
    assert counts["extensions"] == 1


def test_tauri_specta_bindings_ts_generated_and_exports_ipc_commands(repo_root: Path) -> None:
    """T1-156 (F036): Generated apps/desktop/src/lib/bindings.ts exists and exports core IPC commands & AppError/ErrorCode."""
    bindings_path = repo_root / "apps" / "desktop" / "src" / "lib" / "bindings.ts"
    assert bindings_path.is_file(), f"Missing generated tauri-specta bindings at {bindings_path}"
    text = bindings_path.read_text(encoding="utf-8")
    assert len(text) > 500
    assert "AppError" in text and "ErrorCode" in text
    assert ("launchProfile" in text) or ("launch_profile" in text)
    assert ("getAppBootstrap" in text) or ("get_app_bootstrap" in text)
    assert ("exportProfileArchive" in text) or ("export_profile_archive" in text)

"""Tier 2 Module 2.6: Cookies v17/v15/v10 Rollback, .xpi, Clone, .onp, UI Guards & 55/55 ErrorCode Parity Boundaries.

Tests T2-119 through T2-150 (32 tests).
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

import pytest

from fixtures.rfc6238_vectors import ALL_55_ERROR_CODES
from fixtures.sample_cookies import (
    FUTURE_EXPIRY_SEC,
    INVALID_HOST_COOKIES_JSON,
    MALFORMED_JSON_COOKIES,
    MALFORMED_NETSCAPE_COOKIES,
    cookie_editor_json_payload,
    far_future_cookie_json_payload,
    session_cookies_json_payload,
    session_cookies_netscape_payload,
)
from harness.cli_client import CfmCliClient
from harness.fs_sqlite import (
    build_firefox_cookies_db,
    build_malicious_cfmp,
    build_xpi,
    inject_cookie_db_abort_trigger,
    inspect_firefox_cookies_db,
    tamper_cfmp_byte,
)
from harness.scenarios import browser_data_dir, flatten_json_keys, launch_and_capture, seed_active_kernel, wait_until
from harness.ui_driver import RAW_I18N_KEY_RE
from harness.ui_tokens import palette_renders_tokens

pytestmark = pytest.mark.tier2


def test_cookie_import_while_profile_running_blocked(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-119 (F032, E13, ProfileMustBeIdleForCookies): Cookie import while running fails with ProfileMustBeIdleForCookies."""
    seed_active_kernel(cfm_session, tmp_path)
    prof = cfm_session.call("create_profile", {"name": "RunCookieImp"})["profile"]
    launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        cfm_session.call_expect_error(
            "import_profile_cookies",
            "PROFILE_MUST_BE_IDLE_FOR_COOKIES",
            {"profile_id": prof["id"], "format": "json", "mode": "merge", "content": cookie_editor_json_payload()},
            expected_param_keys=("profile_id",),
        )
        assert not (browser_data_dir(isolated_data_root, prof["id"]) / "cookies.sqlite").exists()
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_cookie_export_while_profile_running_blocked(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-120 (F032, E13, ProfileMustBeIdleForCookies): Cookie export while running fails with ProfileMustBeIdleForCookies."""
    seed_active_kernel(cfm_session, tmp_path)
    prof = cfm_session.call("create_profile", {"name": "RunCookieExp"})["profile"]
    launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        cfm_session.call_expect_error(
            "export_profile_cookies",
            "PROFILE_MUST_BE_IDLE_FOR_COOKIES",
            {"profile_id": prof["id"], "format": "json"},
            expected_param_keys=("profile_id",),
        )
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_cookie_invalid_json_syntax_and_missing_fields_rejected(cfm_session, isolated_data_root: Path) -> None:
    """T2-121 (F032, InvalidCookieFormat): Broken JSON and missing domain/name fail leaving existing cookies untouched."""
    prof = cfm_session.call("create_profile", {"name": "BadJsonCookie"})["profile"]
    db_file = browser_data_dir(isolated_data_root, prof["id"]) / "cookies.sqlite"
    build_firefox_cookies_db(db_file, version=17, rows=[{"host": ".keep.com", "name": "KEEP", "value": "ok"}])

    for bad in MALFORMED_JSON_COOKIES:
        cfm_session.call_expect_error(
            "import_profile_cookies",
            "INVALID_COOKIE_FORMAT",
            {"profile_id": prof["id"], "format": "json", "mode": "replace", "content": bad},
            expected_param_keys=("format", "detail"),
        )
    assert inspect_firefox_cookies_db(db_file).by_name("KEEP")["value"] == "ok"


def test_cookie_invalid_netscape_malformed_columns_rejected(cfm_session) -> None:
    """T2-122 (F032, InvalidCookieFormat): Netscape lines with <7 columns or non-integer expiry fail with InvalidCookieFormat."""
    prof = cfm_session.call("create_profile", {"name": "BadNsCookie"})["profile"]
    for bad in MALFORMED_NETSCAPE_COOKIES:
        cfm_session.call_expect_error(
            "import_profile_cookies",
            "INVALID_COOKIE_FORMAT",
            {"profile_id": prof["id"], "format": "netscape", "mode": "merge", "content": bad},
            expected_param_keys=("format", "detail"),
        )


def test_cookie_corrupt_sqlite_triggers_cookie_db_error_and_bak_rollback(
    cfm_session, isolated_data_root: Path
) -> None:
    """T2-123 (F032, E14, CookieDatabaseError): Corrupt cookies.sqlite and mid-Replace SQL abort both fail & restore .bak verbatim."""
    # (a) Corrupt bytes
    p_corrupt = cfm_session.call("create_profile", {"name": "CorruptCookieDb"})["profile"]
    cpath = browser_data_dir(isolated_data_root, p_corrupt["id"]) / "cookies.sqlite"
    cpath.write_bytes(b"NOT_SQLITE_GARBAGE" * 16)
    cfm_session.call_expect_error(
        "import_profile_cookies",
        "COOKIE_DATABASE_ERROR",
        {"profile_id": p_corrupt["id"], "format": "json", "mode": "merge", "content": cookie_editor_json_payload()},
        expected_param_keys=("reason",),
    )

    # (b) Valid DB + BEFORE INSERT RAISE(ABORT) trigger mid-Replace -> .bak restores original rows!
    p_roll = cfm_session.call("create_profile", {"name": "RollbackCookieDb"})["profile"]
    rpath = browser_data_dir(isolated_data_root, p_roll["id"]) / "cookies.sqlite"
    build_firefox_cookies_db(
        rpath,
        version=17,
        rows=[
            {"host": ".orig.com", "name": "ORIG_1", "value": "v1"},
            {"host": ".orig.com", "name": "ORIG_2", "value": "v2"},
        ],
    )
    inject_cookie_db_abort_trigger(rpath)
    cfm_session.call_expect_error(
        "import_profile_cookies",
        "COOKIE_DATABASE_ERROR",
        {"profile_id": p_roll["id"], "format": "json", "mode": "replace", "content": cookie_editor_json_payload()},
        expected_param_keys=("reason",),
    )
    snap = inspect_firefox_cookies_db(rpath)
    assert {r["name"]: r["value"] for r in snap.rows} == {"ORIG_1": "v1", "ORIG_2": "v2"}


def test_cookie_v17_expiry_ms_and_400_day_clamp(cfm_session, isolated_data_root: Path) -> None:
    """T2-124 (F032): Year-2099 cookie stored in v17 DB as milliseconds clamped to <= now_ms + 400d."""
    prof = cfm_session.call("create_profile", {"name": "Clamp400"})["profile"]
    now_ms = int(time.time() * 1000)
    cfm_session.call(
        "import_profile_cookies",
        {"profile_id": prof["id"], "format": "json", "mode": "replace", "content": far_future_cookie_json_payload()},
    )
    snap = inspect_firefox_cookies_db(browser_data_dir(isolated_data_root, prof["id"]) / "cookies.sqlite")
    row = snap.by_name("YEAR_2099")
    assert row is not None
    assert row["expiry"] > 10**12
    assert row["expiry"] <= now_ms + (400 * 86_400_000) + 60_000


def test_cookie_v17_samesite_unset_256_and_no_dropped_columns(cfm_session, isolated_data_root: Path) -> None:
    """T2-125 (F032): Cookie omitting sameSite stores sameSite=256, schemeMap=2 (secure), with zero baseDomain/rawSameSite cols."""
    prof = cfm_session.call("create_profile", {"name": "Unset256"})["profile"]
    payload = json.dumps([{"name": "NO_SS", "value": "v", "domain": ".ex.com", "path": "/", "secure": True, "expirationDate": FUTURE_EXPIRY_SEC}])
    cfm_session.call("import_profile_cookies", {"profile_id": prof["id"], "format": "json", "mode": "replace", "content": payload})
    snap = inspect_firefox_cookies_db(browser_data_dir(isolated_data_root, prof["id"]) / "cookies.sqlite")
    row = snap.by_name("NO_SS")
    assert row["sameSite"] == 256
    assert row["schemeMap"] == 2
    assert "baseDomain" not in snap.columns and "rawSameSite" not in snap.columns


def test_cookie_legacy_v15_sqlite_uses_seconds_and_adapts_columns(cfm_session, isolated_data_root: Path) -> None:
    """T2-126 (F032): Pre-existing Firefox v15 DB (no updateTime) writes expiry in seconds and exports cleanly."""
    prof = cfm_session.call("create_profile", {"name": "LegacyV15"})["profile"]
    db_file = browser_data_dir(isolated_data_root, prof["id"]) / "cookies.sqlite"
    build_firefox_cookies_db(db_file, version=15)

    cfm_session.call("import_profile_cookies", {"profile_id": prof["id"], "format": "json", "mode": "merge", "content": cookie_editor_json_payload()})
    snap = inspect_firefox_cookies_db(db_file)
    assert snap.user_version == 15
    assert snap.by_name("SID")["expiry"] < 10**11  # Unix seconds
    exported = json.loads(cfm_session.call("export_profile_cookies", {"profile_id": prof["id"], "format": "json"}))
    assert any(c["name"] == "SID" for c in exported)


def test_cookie_legacy_v10_sqlite_with_base_domain_adapts_cleanly(cfm_session, isolated_data_root: Path) -> None:
    """T2-127 (F032): Pre-existing Firefox v10 DB with NOT NULL baseDomain & rawSameSite adapts and commits cleanly."""
    prof = cfm_session.call("create_profile", {"name": "LegacyV10"})["profile"]
    db_file = browser_data_dir(isolated_data_root, prof["id"]) / "cookies.sqlite"
    build_firefox_cookies_db(db_file, version=10)

    cfm_session.call("import_profile_cookies", {"profile_id": prof["id"], "format": "json", "mode": "merge", "content": cookie_editor_json_payload()})
    snap = inspect_firefox_cookies_db(db_file)
    sid = snap.by_name("SID")
    assert sid is not None and sid["baseDomain"] and not sid["baseDomain"].startswith(".")


def test_cookie_session_expiry_zero_or_omitted_handled_cleanly(cfm_session, isolated_data_root: Path) -> None:
    """T2-128 (F032): Session cookies (expiry=0/null in JSON and 0 in Netscape) receive synthetic future expiry <=400d."""
    prof = cfm_session.call("create_profile", {"name": "SessionCookies"})["profile"]
    now_ms = int(time.time() * 1000)
    cfm_session.call("import_profile_cookies", {"profile_id": prof["id"], "format": "json", "mode": "merge", "content": session_cookies_json_payload()})
    cfm_session.call("import_profile_cookies", {"profile_id": prof["id"], "format": "netscape", "mode": "merge", "content": session_cookies_netscape_payload()})

    snap = inspect_firefox_cookies_db(browser_data_dir(isolated_data_root, prof["id"]) / "cookies.sqlite")
    for cname in ("SESS_ZERO", "SESS_NULL", "NS_SESS"):
        row = snap.by_name(cname)
        assert row is not None
        assert now_ms < row["expiry"] <= now_ms + 400 * 86_400_000 + 60_000


def test_cookie_rejects_invalid_hosts_like_dot_or_dot_localhost(cfm_session, isolated_data_root: Path) -> None:
    """T2-129 (F032, InvalidCookieFormat): Domains '.', '.localhost', '.127.0.0.1' are rejected or skipped cleanly."""
    prof = cfm_session.call("create_profile", {"name": "InvalidHosts"})["profile"]
    resp = cfm_session.call_raw(
        "import_profile_cookies",
        {"profile_id": prof["id"], "format": "json", "mode": "replace", "content": INVALID_HOST_COOKIES_JSON},
    )
    if not resp.ok:
        assert resp.error is not None and resp.error.code == "INVALID_COOKIE_FORMAT"
    else:
        assert resp.data["added"] == 0 and resp.data["skipped"] == 3


def test_extension_xpi_missing_manifest_json_rejected(cfm_session, isolated_data_root: Path, tmp_path: Path) -> None:
    """T2-130 (F033, InvalidAddonManifest): .xpi missing manifest.json returns InvalidAddonManifest with zero orphan dirs."""
    bad = build_xpi(tmp_path / "nomf.xpi", omit_manifest=True)
    cfm_session.call_expect_error("import_extension_xpi", "INVALID_ADDON_MANIFEST", {"xpi_path": str(bad)}, expected_param_keys=("reason",))
    assert not list((isolated_data_root / "extensions").iterdir())


def test_extension_xpi_malformed_json_or_missing_name_version_rejected(cfm_session, tmp_path: Path) -> None:
    """T2-131 (F033, InvalidAddonManifest): Broken JSON, missing name/version, and manifest_version=99 return InvalidAddonManifest."""
    cases = [
        build_xpi(tmp_path / "broken.xpi", raw_manifest_bytes=b"{not json"),
        build_xpi(tmp_path / "noname.xpi", manifest={"manifest_version": 3, "version": "1.0"}),
        build_xpi(tmp_path / "nover.xpi", manifest={"manifest_version": 3, "name": "NoVer"}),
        build_xpi(tmp_path / "badmv.xpi", manifest={"manifest_version": 99, "name": "BadMV", "version": "1.0"}),
    ]
    for path in cases:
        cfm_session.call_expect_error("import_extension_xpi", "INVALID_ADDON_MANIFEST", {"xpi_path": str(path)}, expected_param_keys=("reason",))


def test_extension_xpi_invalid_gecko_id_format_rejected(cfm_session, tmp_path: Path) -> None:
    """T2-132 (F033, InvalidAddonManifest): Invalid browser_specific_settings.gecko.id fails with InvalidAddonManifest."""
    bad = build_xpi(
        tmp_path / "badid.xpi",
        manifest={"manifest_version": 3, "name": "BadId", "version": "1.0", "browser_specific_settings": {"gecko": {"id": "bad id with spaces!!"}}},
    )
    cfm_session.call_expect_error("import_extension_xpi", "INVALID_ADDON_MANIFEST", {"xpi_path": str(bad)}, expected_param_keys=("reason",))


def test_extension_xpi_without_gecko_id_accepted_with_synthetic_id(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-133 (F033): Unsigned MV3 .xpi omitting gecko.id receives a valid synthetic addon_id and mounts on launch."""
    seed_active_kernel(cfm_session, tmp_path)
    xpi = build_xpi(tmp_path / "noid.xpi", manifest={"manifest_version": 3, "name": "NoIdTemp", "version": "1.0"})
    ext = cfm_session.call("import_extension_xpi", {"xpi_path": str(xpi)})
    assert "@" in ext["addon_id"] or ext["addon_id"].startswith("{")

    prof = cfm_session.call("create_profile", {"name": "MountSynth"})["profile"]
    cfm_session.call("set_profile_extensions", {"profile_id": prof["id"], "extension_ids": [ext["id"]], "ubo_enabled": False})
    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        addons = [Path(a).resolve() for a in cap["camou_config"]["parsed"].get("addons", [])]
        assert (isolated_data_root / ext["dir_rel_path"]).resolve() in addons
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_extension_xpi_zip_slip_relative_and_absolute_blocked(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-134 (F033, E15, ZipSlipDetected): Relative ../../ and absolute path entries in .xpi trigger ZipSlipDetected."""
    abs_target = str(tmp_path / "evil_ext_abs.js")
    for idx, entry in enumerate(("../../evil_ext.js", abs_target)):
        bad = build_xpi(tmp_path / f"slip_{idx}.xpi", extra_entries={entry: b"alert(1)"})
        cfm_session.call_expect_error("import_extension_xpi", "ZIP_SLIP_DETECTED", {"xpi_path": str(bad)}, expected_param_keys=("entry",))
    assert not Path(abs_target).exists()
    assert not (isolated_data_root / "evil_ext.js").exists()


def test_extension_not_found_on_toggle_delete_bind(cfm_session) -> None:
    """T2-135 (F033, ExtensionNotFound): Nonexistent extension UUID returns ExtensionNotFound across toggle/delete/bind."""
    missing = "00000000-0000-4000-8000-000000000335"
    prof = cfm_session.call("create_profile", {"name": "ExtMissing"})["profile"]
    for cmd, args in (
        ("set_extension_default", {"id": missing, "enabled": True}),
        ("delete_extension", {"id": missing}),
        ("set_profile_extensions", {"profile_id": prof["id"], "extension_ids": [missing], "ubo_enabled": True}),
    ):
        cfm_session.call_expect_error(cmd, "EXTENSION_NOT_FOUND", args, expected_param_keys=("extension_id",))


def test_clone_while_running_with_copy_cookies_true_blocked(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-136 (F034, ProfileAlreadyRunning): Cloning a running profile with copy_cookies=true returns ProfileAlreadyRunning."""
    seed_active_kernel(cfm_session, tmp_path)
    prof = cfm_session.call("create_profile", {"name": "RunningCloneSrc"})["profile"]
    launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        cfm_session.call_expect_error(
            "clone_profile",
            "PROFILE_ALREADY_RUNNING",
            {"id": prof["id"], "opts": {"new_name": "ShouldFail", "copy_cookies": True, "copy_proxy": False, "copy_extensions": False}},
            expected_param_keys=("profile_id", "pid"),
        )
        assert len(cfm_session.call("list_profiles", {"filter": {}})) == 1
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_clone_repeated_5_times_never_duplicates_source_preset(cfm_session) -> None:
    """T2-137 (F034, E19): Cloning a profile 5 times guarantees every clone gets a distinct preset_id != source."""
    src = cfm_session.call("create_profile", {"name": "OriginPreset"})["profile"]
    src_preset = cfm_session.call("get_profile_detail", {"id": src["id"]})["fingerprint"]["preset_id"]
    seen_ids = {src["id"]}
    for i in range(5):
        cl = cfm_session.call(
            "clone_profile",
            {"id": src["id"], "opts": {"new_name": f"Clone-{i}", "copy_cookies": False, "copy_proxy": False, "copy_extensions": False}},
        )["profile"]
        assert cl["id"] not in seen_ids
        seen_ids.add(cl["id"])
        cl_preset = cfm_session.call("get_profile_detail", {"id": cl["id"]})["fingerprint"]["preset_id"]
        assert cl_preset != src_preset


def test_cfmp_export_while_running_blocked(cfm_session, isolated_data_root: Path, tmp_path: Path) -> None:
    """T2-138 (F035, ProfileAlreadyRunning): Exporting a running profile fails with ProfileAlreadyRunning and writes no file."""
    seed_active_kernel(cfm_session, tmp_path)
    prof = cfm_session.call("create_profile", {"name": "RunningExport"})["profile"]
    out = tmp_path / "should_not_exist.onp"
    launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        cfm_session.call_expect_error(
            "export_profile_archive",
            "PROFILE_ALREADY_RUNNING",
            {"profile_id": prof["id"], "dest_path": str(out), "password": None, "opts": {"include_accounts": False}},
            expected_param_keys=("profile_id", "pid"),
        )
        assert not out.exists()
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_cfmp_import_bad_magic_version_or_truncated_returns_invalid_format(cfm_session, tmp_path: Path) -> None:
    """T2-139 (F035, ArchiveInvalidFormat): All 7 malformed ONIP archive headers/payloads (incl. legacy CFMP\\x01) return ArchiveInvalidFormat(reason)."""
    cases = [
        build_malicious_cfmp(tmp_path / "bad_magic.onp", raw_bytes=b"NOPE\x01\x00" + b"x" * 32),
        build_malicious_cfmp(tmp_path / "legacy_cfmp.onp", raw_bytes=b"CFMP\x01\x00" + b"x" * 32),
        build_malicious_cfmp(tmp_path / "bad_ver.onp", raw_bytes=b"ONIP\xff\x00" + b"x" * 32),
        build_malicious_cfmp(tmp_path / "bad_mode.onp", raw_bytes=b"ONIP\x01\xff" + b"x" * 32),
        build_malicious_cfmp(tmp_path / "trunc.onp", raw_bytes=b"ONI"),
        build_malicious_cfmp(tmp_path / "nonzip.onp", raw_bytes=b"ONIP\x01\x00NOT_A_ZIP_PAYLOAD"),
        build_malicious_cfmp(tmp_path / "nomf.onp", include_manifest=False),
    ]
    for path in cases:
        cfm_session.call_expect_error(
            "import_profile_archive", "ARCHIVE_INVALID_FORMAT", {"src_path": str(path), "password": None}, expected_param_keys=("reason",)
        )
    assert cfm_session.call("list_profiles", {"filter": {}}) == []


def test_cfmp_import_encrypted_without_password_returns_password_required(cfm_session, tmp_path: Path) -> None:
    """T2-140 (F035, ArchivePasswordRequired): Importing mode 0x01 .onp with password=null returns ArchivePasswordRequired."""
    prof = cfm_session.call("create_profile", {"name": "NeedPw"})["profile"]
    dest = tmp_path / "enc.onp"
    cfm_session.call("export_profile_archive", {"profile_id": prof["id"], "dest_path": str(dest), "password": "Secret#140", "opts": {"include_accounts": False}})
    cfm_session.call_expect_error("import_profile_archive", "ARCHIVE_PASSWORD_REQUIRED", {"src_path": str(dest), "password": None})


def test_cfmp_import_encrypted_wrong_password_returns_decryption_failed(cfm_session, tmp_path: Path) -> None:
    """T2-141 (F035, E20, ArchiveDecryptionFailed): Wrong password returns ArchiveDecryptionFailed with zero orphan profiles."""
    prof = cfm_session.call("create_profile", {"name": "WrongPw"})["profile"]
    dest = tmp_path / "enc141.onp"
    cfm_session.call("export_profile_archive", {"profile_id": prof["id"], "dest_path": str(dest), "password": "Right#141", "opts": {"include_accounts": False}})
    cfm_session.call_expect_error("import_profile_archive", "ARCHIVE_DECRYPTION_FAILED", {"src_path": str(dest), "password": "Wrong!"})
    assert len(cfm_session.call("list_profiles", {"filter": {}})) == 1


def test_cfmp_import_encrypted_tampered_ciphertext_returns_decryption_failed(cfm_session, tmp_path: Path) -> None:
    """T2-142 (F035, E20, ArchiveDecryptionFailed): Flipping 1 bit in AEAD tag/ciphertext fails with ArchiveDecryptionFailed."""
    prof = cfm_session.call("create_profile", {"name": "TamperCfmp"})["profile"]
    src = tmp_path / "orig.onp"
    cfm_session.call("export_profile_archive", {"profile_id": prof["id"], "dest_path": str(src), "password": "Right#142", "opts": {"include_accounts": False}})
    bad = tamper_cfmp_byte(src, tmp_path / "tampered.onp")
    cfm_session.call_expect_error("import_profile_archive", "ARCHIVE_DECRYPTION_FAILED", {"src_path": str(bad), "password": "Right#142"})


def test_cfmp_import_zip_slip_blocked(cfm_session, isolated_data_root: Path, tmp_path: Path) -> None:
    """T2-143 (F035, E15, ZipSlipDetected): Plaintext .onp containing browser_data/../../../evil_cfmp.txt fails with ZipSlipDetected."""
    evil = build_malicious_cfmp(tmp_path / "slip.onp", zip_slip_entry="browser_data/../../../evil_cfmp.txt")
    cfm_session.call_expect_error(
        "import_profile_archive", "ZIP_SLIP_DETECTED", {"src_path": str(evil), "password": None}, expected_param_keys=("entry",)
    )
    assert not (isolated_data_root / "evil_cfmp.txt").exists()
    assert cfm_session.call("list_profiles", {"filter": {}}) == []


def test_cfmp_import_same_machine_generates_fresh_uuids_no_collision(cfm_session, tmp_path: Path) -> None:
    """T2-144 (F035, E20): Re-importing .onp into the same DataRoot allocates brand-new profile & account UUIDs."""
    prof = cfm_session.call("create_profile", {"name": "SameMachine"})["profile"]
    acc = cfm_session.call("upsert_profile_account", {"profile_id": prof["id"], "service_label": "G", "username_or_email": "s@e.c", "secret_notes": "orig"})
    dest = tmp_path / "same.onp"
    cfm_session.call("export_profile_archive", {"profile_id": prof["id"], "dest_path": str(dest), "password": None, "opts": {"include_accounts": True}})

    imp = cfm_session.call("import_profile_archive", {"src_path": str(dest), "password": None})["profile"]
    assert imp["id"] != prof["id"]
    imp_accs = cfm_session.call("list_profile_accounts", {"profile_id": imp["id"]})
    assert len(imp_accs) == 1 and imp_accs[0]["id"] != acc["id"]
    assert cfm_session.call("reveal_account_secret_notes", {"account_id": acc["id"]}) == "orig"


@pytest.mark.ui
def test_ui_zero_console_errors_and_page_errors_across_all_views(
    vite_server_factory, ui_session_factory, cfm_session
) -> None:
    """T2-145 (F037, F038, F040): Light->Dark->Light theme roundtrip + all 5 views + en-US->zh-CN->en-US roundtrip produce 0 console/page errors."""
    cfm_session.call("update_settings", {"patch": {"theme": "light"}})
    vite = vite_server_factory()
    vite.start()
    try:
        ui = ui_session_factory(locale="en-US", cfm_session=cfm_session)
        ui.goto(vite.base_url + "/")
        ui.page.wait_for_load_state("networkidle")

        def _palette() -> tuple[set[str], set[str]]:
            res = ui.page.evaluate(
                """() => {
                    const bgs = new Set(), bds = new Set();
                    for (const el of document.querySelectorAll('html,body,main,aside,nav,header,footer,div,section')) {
                        const cs = getComputedStyle(el);
                        if (cs.backgroundColor) bgs.add(cs.backgroundColor);
                        for (const side of ['borderTopColor', 'borderRightColor', 'borderBottomColor', 'borderLeftColor']) {
                            if (cs[side]) bds.add(cs[side]);
                        }
                    }
                    return { bgs: Array.from(bgs), bds: Array.from(bds) };
                }"""
            )
            return set(res["bgs"]), set(res["bds"])

        # Compare the painted palette with the current CSS tokens (tokens.css) instead of hard-coded hex values.
        def _is_light() -> bool:
            return palette_renders_tokens(ui.page, light=True)

        def _is_dark() -> bool:
            return palette_renders_tokens(ui.page, light=False)

        # 1. Theme toggle roundtrip: Light -> Dark -> Light verifying computed palette changes
        assert _is_light(), f"Expected initial Light palette, got {_palette()!r}"
        bgs_light_before, _ = _palette()
        theme_btn = ui.page.get_by_role("button", name=re.compile(r"theme|dark|light|外观|主题", re.I)).first
        theme_btn.click()
        wait_until(
            lambda: (ui.page.wait_for_timeout(80) or True) and _is_dark(),
            timeout=5.0,
            interval=0.02,
            msg="Light -> Dark theme toggle",
        )
        bgs_dark, _ = _palette()
        assert bgs_dark != bgs_light_before

        theme_btn.click()
        wait_until(
            lambda: (ui.page.wait_for_timeout(80) or True) and _is_light(),
            timeout=5.0,
            interval=0.02,
            msg="Dark -> Light theme toggle",
        )

        # 2. Traverse all 5 views (ending on Settings for language roundtrip)
        for label in ("Proxies", "Extensions", "Trash", "Profiles", "Settings"):
            ui.page.get_by_role("button", name=re.compile(label, re.I)).first.click()
            ui.page.wait_for_timeout(150)
            assert not RAW_I18N_KEY_RE.search(ui.page.locator("body").inner_text())

        # 3. Language roundtrip: en-US -> zh-CN -> en-US
        zh_card = ui.page.locator("[data-testid='settings-language-option-zh-CN']")
        en_card = ui.page.locator("[data-testid='settings-language-option-en-US']")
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
            msg="en-US -> zh-CN switch",
        )
        assert not RAW_I18N_KEY_RE.search(ui.page.locator("body").inner_text())

        if en_card.count() > 0:
            en_card.first.click()
        else:
            lang_sel = ui.page.locator("select, [role='combobox']").filter(
                has_text=re.compile(r"English|中文|en-US|zh-CN", re.I)
            ).first
            if lang_sel.evaluate("el => el.tagName") == "SELECT":
                lang_sel.select_option("en-US")
            else:
                lang_sel.click()
                ui.page.get_by_text(re.compile(r"English|en-US")).first.click()
        wait_until(
            lambda: (ui.page.wait_for_timeout(80) or True) and ("Settings" in ui.page.locator("body").inner_text()),
            timeout=5.0,
            interval=0.02,
            msg="zh-CN -> en-US switch",
        )
        assert not RAW_I18N_KEY_RE.search(ui.page.locator("body").inner_text())

        assert ui.console_errors == []
        assert ui.page_errors == []
        ui.assert_clean()
    finally:
        vite.stop()


def test_ui_i18n_all_55_error_codes_mapped_in_en_and_zh(repo_root: Path) -> None:
    """T2-146 (F004, F038): ALL 55 ErrorCode variants have non-empty actionable translations in BOTH en-US.json & zh-CN.json."""
    locales_dir = repo_root / "apps" / "desktop" / "src" / "i18n" / "locales"
    en = json.loads((locales_dir / "en-US.json").read_text(encoding="utf-8"))
    zh = json.loads((locales_dir / "zh-CN.json").read_text(encoding="utf-8"))
    en_flat = flatten_json_keys(en)
    zh_flat = flatten_json_keys(zh)

    for code in ALL_55_ERROR_CODES:
        en_matches = [v for k, v in en_flat.items() if k.endswith(f".{code}") or k == f"errors.{code}" or k == code]
        zh_matches = [v for k, v in zh_flat.items() if k.endswith(f".{code}") or k == f"errors.{code}" or k == code]
        assert en_matches and str(en_matches[0]).strip(), f"Missing en-US translation for ErrorCode {code!r}"
        assert zh_matches and str(zh_matches[0]).strip(), f"Missing zh-CN translation for ErrorCode {code!r}"
        assert str(en_matches[0]).strip().lower() != "error occurred", f"Generic error prose for {code!r}"


@pytest.mark.ui
def test_ui_i18n_missing_key_falls_back_to_en_us(
    vite_server_factory,
    ui_session_factory,
    cfm_cli_bin: Path,
    isolated_xdg_home: Path,
    repo_root: Path,
    tmp_path: Path,
) -> None:
    """T2-147 (F038): Unsupported OS locales (es-ES, de-DE) transparently fall back to complete en-US bundle at runtime with zero raw i18n keys."""
    # 1. Verify canonical en-US.json fallback localization bundle is complete (external asset, zero internal TS grepping)
    en_path = repo_root / "apps" / "desktop" / "src" / "i18n" / "locales" / "en-US.json"
    assert en_path.is_file(), f"Missing canonical fallback locale bundle {en_path}"
    en_flat = flatten_json_keys(json.loads(en_path.read_text(encoding="utf-8")))
    assert len(en_flat) >= 55, f"Canonical en-US.json fallback bundle unexpectedly sparse ({len(en_flat)} keys)"
    assert all(isinstance(v, str) and v.strip() for v in en_flat.values())

    # 2. Boot Playwright Chromium under unsupported OS locales and verify opaque-box runtime en-US fallback
    vite = vite_server_factory()
    vite.start()
    try:
        for unsupported_locale in ("es-ES", "de-DE"):
            cli = CfmCliClient(
                cfm_cli_bin,
                data_dir=tmp_path / f"root_{unsupported_locale}",
                xdg_data_home=isolated_xdg_home,
            )
            with cli.session() as sess:
                ui = ui_session_factory(locale=unsupported_locale, cfm_session=sess)
                ui.goto(vite.base_url + "/")
                ui.page.wait_for_load_state("networkidle")
                for nav in ("Profiles", "Proxies", "Extensions", "Trash", "Settings"):
                    ui.page.get_by_role("button", name=re.compile(nav, re.I)).first.click()
                    ui.page.wait_for_timeout(120)
                    txt = ui.page.locator("body").inner_text()
                    assert "Profiles" in txt and "Settings" in txt, (
                        f"Locale {unsupported_locale!r} failed to fall back to en-US on {nav} view"
                    )
                    # Native language selector option '简体中文' is always rendered in Settings language cards
                    txt_without_lang_opt = txt.replace("简体中文", "")
                    assert not re.search(r"[\u4e00-\u9fff]", txt_without_lang_opt), (
                        f"Locale {unsupported_locale!r} unexpectedly rendered zh-CN instead of en-US"
                    )
                    assert not RAW_I18N_KEY_RE.search(txt), (
                        f"Raw i18n key leaked under fallback locale {unsupported_locale!r} on {nav} view"
                    )
                ui.assert_clean()
    finally:
        vite.stop()


@pytest.mark.ui
def test_ui_manager_exit_guard_warns_about_bridge_killswitch(
    vite_server_factory, ui_session_factory, cfm_session
) -> None:
    """T2-148 (F036, F039, E21): Emitting onigiri://app-close-requested opens Exit Guard dialog warning about proxy bridge Kill-Switch."""
    vite = vite_server_factory()
    vite.start()
    try:
        ui = ui_session_factory(locale="en-US", cfm_session=cfm_session)
        ui.goto(vite.base_url + "/")
        ui.page.wait_for_load_state("networkidle")
        ui.emit_window_event("onigiri://app-close-requested", {"running_count": 2, "running_profile_names": ["Gmail #1", "Ads #2"]})
        exit_dlg = ui.page.locator("[role='dialog'], [role='alertdialog']").filter(
            has_text=re.compile(r"Gmail #1")
        ).first
        exit_dlg.wait_for(state="visible", timeout=5000)
        dlg_txt = exit_dlg.inner_text()
        assert "Gmail #1" in dlg_txt and "Ads #2" in dlg_txt
        assert re.search(r"proxy|bridge|kill", dlg_txt, re.I), f"Exit Guard missing proxy/bridge/Kill-Switch text: {dlg_txt!r}"
        assert exit_dlg.get_by_role("button", name=re.compile(r"Cancel|取消", re.I)).first.is_visible()
        assert exit_dlg.get_by_role("button", name=re.compile(r"Stop|Exit|Close|停止|退出|关闭", re.I)).first.is_visible()
        ui.assert_clean()
    finally:
        vite.stop()


@pytest.mark.ui
def test_ui_unlock_gate_blocks_app_until_valid_password(
    vite_server_factory, ui_session_factory, cfm_session
) -> None:
    """T2-149 (F010, F039): When vault is locked, UnlockGate blocks workspace, rejects wrong pw, and unlocks on right pw."""
    cfm_session.call("enable_master_password", {"password": "GateSecret#149"})
    cfm_session.call("lock_vault")
    vite = vite_server_factory()
    vite.start()
    try:
        ui = ui_session_factory(locale="en-US", cfm_session=cfm_session)
        ui.goto(vite.base_url + "/")
        ui.page.wait_for_load_state("networkidle")

        pw_input = ui.page.locator("input[type='password']").first
        pw_input.wait_for(state="visible", timeout=5000)

        # Wrong password: pump Playwright until debug-build Argon2id finishes and localized error renders
        unlock_before = sum(1 for c in ui.ipc_calls if c["cmd"] == "unlock_vault")
        body_before_wrong = ui.page.locator("body").inner_text()
        pw_input.fill("WrongPassword!")
        ui.page.get_by_role("button", name=re.compile(r"Unlock|解锁", re.I)).first.click()
        wait_until(
            lambda: (ui.page.wait_for_timeout(100) or True)
            and sum(1 for c in ui.ipc_calls if c["cmd"] == "unlock_vault") > unlock_before
            and ui.page.locator("body").inner_text() != body_before_wrong,
            timeout=10.0,
            interval=0.02,
            msg="UnlockGate wrong-password localized error after Argon2id",
        )
        assert cfm_session.call("get_vault_status")["unlocked"] is False
        body_wrong = ui.page.locator("body").inner_text()
        assert "INVALID_MASTER_PASSWORD" not in body_wrong
        assert "InvalidMasterPassword" not in body_wrong
        assert not RAW_I18N_KEY_RE.search(body_wrong)

        # Correct password: pump Playwright until debug-build Argon2id unlocks vault & workspace mounts
        pw_input.fill("GateSecret#149")
        ui.page.get_by_role("button", name=re.compile(r"Unlock|解锁", re.I)).first.click()
        wait_until(
            lambda: (ui.page.wait_for_timeout(100) or True)
            and bool(cfm_session.call("get_vault_status")["unlocked"])
            and "Profiles" in ui.page.locator("body").inner_text(),
            timeout=10.0,
            interval=0.02,
            msg="UnlockGate valid password unlock & Profiles render",
        )
        assert cfm_session.call("get_vault_status")["unlocked"] is True
        assert "Profiles" in ui.page.locator("body").inner_text()
        ui.assert_clean()
    finally:
        vite.stop()


def test_error_code_contract_55_variants_match_bindings_ts(repo_root: Path) -> None:
    """T2-150 (F004, F036): Generated bindings.ts exports ALL 55 authoritative ErrorCode variants verbatim."""
    bindings_path = repo_root / "apps" / "desktop" / "src" / "lib" / "bindings.ts"
    assert bindings_path.is_file(), f"Missing bindings.ts at {bindings_path}"
    txt = bindings_path.read_text(encoding="utf-8")
    missing = [code for code in ALL_55_ERROR_CODES if f'"{code}"' not in txt and f"'{code}'" not in txt]
    assert not missing, f"bindings.ts missing ErrorCode variants: {missing!r}"

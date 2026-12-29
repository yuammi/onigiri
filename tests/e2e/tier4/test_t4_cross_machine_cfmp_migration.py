"""Tier 4 Scenario T4-06: Cross-Machine Encrypted `.onp` Profile Migration.

Features: F008, F011, F016, F024, F030, F032, F033, F035.
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from fixtures.rfc6238_vectors import CANONICAL_B32_SECRET, verify_live_totp_code
from fixtures.sample_cookies import cookie_editor_json_payload
from harness.cli_client import CfmCliClient
from harness.fs_sqlite import assert_no_plaintext_secrets, inspect_firefox_cookies_db, parse_cfmp
from harness.scenarios import browser_data_dir, launch_and_capture, seed_active_kernel

pytestmark = [pytest.mark.tier4, pytest.mark.slow]


def test_t4_06_cross_machine_cfmp_migration(
    cfm_cli_bin: Path, isolated_xdg_home: Path, tmp_path: Path
) -> None:
    """T4-06: Export encrypted .onp on Machine 1 -> verify zero leaks -> reject missing/wrong pw on Machine 2 -> import & launch."""
    m1_root, m2_root = tmp_path / "machine_1", tmp_path / "machine_2"
    archive = tmp_path / "migration.onp"
    urls = ["https://ads.google.com", "https://mail.google.com"]

    c1 = CfmCliClient(cfm_cli_bin, data_dir=m1_root, xdg_data_home=isolated_xdg_home)
    with c1.session() as s1:
        seed_active_kernel(s1, tmp_path, version="159.0-beta.43")
        win_p = s1.call("list_device_presets", {"target_os": "windows"})[0]
        prof1 = s1.call(
            "create_profile",
            {
                "name": "MigrateWinProf",
                "target_os": "windows",
                "preset_id": win_p["preset_id"],
                "startup_urls": urls,
                "notes": "Cross-machine handover",
            },
        )["profile"]
        s1.call("import_profile_cookies", {"profile_id": prof1["id"], "format": "json", "mode": "replace", "content": cookie_editor_json_payload()})
        s1.call("upsert_profile_account", {"profile_id": prof1["id"], "service_label": "Google", "username_or_email": "m1@corp.test", "secret_notes": "M1_SECRET_NOTE", "totp_secret": CANONICAL_B32_SECRET})
        s1.call("upsert_profile_account", {"profile_id": prof1["id"], "service_label": "Ads", "username_or_email": "ads1@corp.test", "secret_notes": "ADS_SECRET_NOTE"})
        hw1 = s1.call("get_profile_detail", {"id": prof1["id"]})["fingerprint"]["hardware"]

        s1.call(
            "export_profile_archive",
            {"profile_id": prof1["id"], "dest_path": str(archive), "password": "CrossMachine#2026", "opts": {"include_accounts": True}},
        )

    parsed = parse_cfmp(archive)
    assert parsed.magic == b"ONIP\x02" and parsed.mode == 0x01
    assert b"PK\x03\x04" not in archive.read_bytes()
    assert_no_plaintext_secrets([archive], ["m1@corp.test", "M1_SECRET_NOTE", "ADS_SECRET_NOTE", CANONICAL_B32_SECRET, "g.a000-google-sid-value"])

    c2 = CfmCliClient(cfm_cli_bin, data_dir=m2_root, xdg_data_home=isolated_xdg_home)
    with c2.session() as s2:
        seed_active_kernel(s2, tmp_path, version="159.0-beta.43")
        s2.call_expect_error("import_profile_archive", "ARCHIVE_PASSWORD_REQUIRED", {"src_path": str(archive), "password": None})
        s2.call_expect_error("import_profile_archive", "ARCHIVE_DECRYPTION_FAILED", {"src_path": str(archive), "password": "WrongPassword!"})
        assert s2.call("list_profiles", {"filter": {}}) == []

        prof2 = s2.call("import_profile_archive", {"src_path": str(archive), "password": "CrossMachine#2026"})["profile"]
        assert prof2["id"] != prof1["id"]
        d2 = s2.call("get_profile_detail", {"id": prof2["id"]})
        assert d2["fingerprint"]["hardware"] == hw1

        snap2 = inspect_firefox_cookies_db(browser_data_dir(m2_root, prof2["id"]) / "cookies.sqlite")
        assert snap2.user_version == 17 and snap2.by_name("SID") is not None

        accs2 = {a["service_label"]: a for a in s2.call("list_profile_accounts", {"profile_id": prof2["id"]})}
        assert s2.call("reveal_account_secret_notes", {"account_id": accs2["Google"]["id"]}) == "M1_SECRET_NOTE"
        assert s2.call("reveal_account_secret_notes", {"account_id": accs2["Ads"]["id"]}) == "ADS_SECRET_NOTE"

        now = int(time.time())
        codes = s2.call("get_profile_totp_codes", {"profile_ids": [prof2["id"]]})
        entry = (codes[prof2["id"]][0] if isinstance(codes[prof2["id"]], list) else codes[prof2["id"]]) if isinstance(codes, dict) else codes[0]
        assert verify_live_totp_code(entry["code"], CANONICAL_B32_SECRET, int(entry["remaining_seconds"]), now=now)

        cap = launch_and_capture(s2, m2_root, prof2["id"])
        try:
            assert cap["argv"][-2:] == urls
        finally:
            s2.call("stop_profile", {"id": prof2["id"]})

"""Tier 2 Module 2.2: Profiles, Groups, Tags, Trash & Accounts Boundary/Negative Tests.

Tests T2-027 through T2-046 (20 tests).
"""

from __future__ import annotations

import shutil
import sqlite3
import time
from pathlib import Path

import pytest

from harness.scenarios import launch_and_capture, seed_active_kernel, seed_proxy

pytestmark = pytest.mark.tier2


def test_profile_create_empty_or_whitespace_name_validation_failed(cfm_session) -> None:
    """T2-027 (F013, ValidationFailed): Empty or whitespace-only profile names fail with ValidationFailed(field='name')."""
    for bad in ("", "   \t  "):
        err = cfm_session.call_expect_error(
            "create_profile", "VALIDATION_FAILED", {"name": bad}, expected_param_keys=("field", "reason")
        )
        assert err.params["field"] == "name"


def test_profile_update_invalid_startup_url_validation_failed(cfm_session) -> None:
    """T2-028 (F013, ValidationFailed): Invalid startup URL or empty name on update fails cleanly leaving original intact."""
    prof = cfm_session.call("create_profile", {"name": "ValidProf", "startup_urls": ["https://mail.google.com"]})["profile"]
    cfm_session.call_expect_error(
        "update_profile",
        "VALIDATION_FAILED",
        {"id": prof["id"], "req": {"name": "ValidProf", "startup_urls": ["not a url :::"]}},
        expected_param_keys=("field", "reason"),
    )
    cfm_session.call_expect_error(
        "update_profile",
        "VALIDATION_FAILED",
        {"id": prof["id"], "req": {"name": ""}},
        expected_param_keys=("field", "reason"),
    )
    d = cfm_session.call("get_profile_detail", {"id": prof["id"]})
    assert d.get("profile", d)["name"] == "ValidProf"


def test_profile_not_found_across_all_profile_commands(cfm_session, tmp_path: Path) -> None:
    """T2-029 (F013, ProfileNotFound): Missing UUID returns ProfileNotFound(profile_id) across all 9 profile commands."""
    missing = "00000000-0000-4000-8000-000000000229"
    calls = [
        ("get_profile_detail", {"id": missing}),
        ("update_profile", {"id": missing, "req": {"name": "X"}}),
        ("clone_profile", {"id": missing, "opts": {"new_name": "C", "copy_cookies": False, "copy_proxy": False, "copy_extensions": False}}),
        ("move_profile_to_trash", {"id": missing}),
        ("launch_profile", {"id": missing, "opts": {"force_ignore_warnings": False}}),
        ("assign_profile_proxy", {"profile_id": missing, "proxy_id": None}),
        ("list_profile_accounts", {"profile_id": missing}),
        ("preview_fingerprint_preflight", {"profile_id": missing}),
        ("export_profile_archive", {"profile_id": missing, "dest_path": str(tmp_path / "m.onp"), "password": None, "opts": {"include_accounts": False}}),
    ]
    for cmd, args in calls:
        err = cfm_session.call_expect_error(cmd, "PROFILE_NOT_FOUND", args, expected_param_keys=("profile_id",))
        assert err.params["profile_id"] == missing


def test_group_duplicate_name_returns_duplicate_name(cfm_session) -> None:
    """T2-030 (F014, DuplicateName): Creating a second group with duplicate name returns DuplicateName(entity, name)."""
    cfm_session.call("upsert_group", {"name": "Google Ads"})
    err = cfm_session.call_expect_error(
        "upsert_group", "DUPLICATE_NAME", {"name": "Google Ads"}, expected_param_keys=("entity", "name")
    )
    assert err.params["name"] == "Google Ads"


def test_tag_duplicate_name_returns_duplicate_name(cfm_session) -> None:
    """T2-031 (F014, DuplicateName): Creating a second tag with duplicate name returns DuplicateName(entity, name)."""
    cfm_session.call("upsert_tag", {"name": "VIP"})
    err = cfm_session.call_expect_error(
        "upsert_tag", "DUPLICATE_NAME", {"name": "VIP"}, expected_param_keys=("entity", "name")
    )
    assert err.params["name"] == "VIP"


def test_group_not_found_on_delete_and_assign(cfm_session) -> None:
    """T2-032 (F014, GroupNotFound): Deleting or assigning nonexistent group UUID returns GroupNotFound(group_id)."""
    missing = "00000000-0000-4000-8000-000000000232"
    cfm_session.call_expect_error("delete_group", "GROUP_NOT_FOUND", {"id": missing}, expected_param_keys=("group_id",))
    cfm_session.call_expect_error(
        "create_profile", "GROUP_NOT_FOUND", {"name": "BadGrp", "group_id": missing}, expected_param_keys=("group_id",)
    )


def test_tag_not_found_on_delete_and_assign(cfm_session) -> None:
    """T2-033 (F014, TagNotFound): Deleting or attaching nonexistent tag UUID returns TagNotFound(tag_id)."""
    missing = "00000000-0000-4000-8000-000000000233"
    cfm_session.call_expect_error("delete_tag", "TAG_NOT_FOUND", {"id": missing}, expected_param_keys=("tag_id",))
    cfm_session.call_expect_error(
        "create_profile", "TAG_NOT_FOUND", {"name": "BadTag", "tag_ids": [missing]}, expected_param_keys=("tag_id",)
    )


def test_account_not_found_on_reveal_update_delete(cfm_session) -> None:
    """T2-034 (F016, AccountNotFound): Nonexistent account UUID returns AccountNotFound(account_id)."""
    missing = "00000000-0000-4000-8000-000000000234"
    cfm_session.call_expect_error(
        "reveal_account_secret_notes", "ACCOUNT_NOT_FOUND", {"account_id": missing}, expected_param_keys=("account_id",)
    )
    cfm_session.call_expect_error(
        "delete_profile_account", "ACCOUNT_NOT_FOUND", {"account_id": missing}, expected_param_keys=("account_id",)
    )


def test_trash_delete_running_profile_blocked(cfm_session, isolated_data_root: Path, tmp_path: Path) -> None:
    """T2-035 (F015, ProfileAlreadyRunning): Moving a running profile to Trash is blocked with ProfileAlreadyRunning."""
    seed_active_kernel(cfm_session, tmp_path)
    prof = cfm_session.call("create_profile", {"name": "NoTrashRunning"})["profile"]
    launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        cfm_session.call_expect_error(
            "move_profile_to_trash",
            "PROFILE_ALREADY_RUNNING",
            {"id": prof["id"]},
            expected_param_keys=("profile_id", "pid"),
        )
        assert prof["id"] in cfm_session.call("get_running_profile_ids")
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_launch_trashed_profile_blocked(cfm_session, tmp_path: Path) -> None:
    """T2-036 (F015, ProfileInTrash): Launching a trashed profile fails with ProfileInTrash(profile_id)."""
    seed_active_kernel(cfm_session, tmp_path)
    prof = cfm_session.call("create_profile", {"name": "TrashedNoLaunch"})["profile"]
    cfm_session.call("move_profile_to_trash", {"id": prof["id"]})
    cfm_session.call_expect_error(
        "launch_profile",
        "PROFILE_IN_TRASH",
        {"id": prof["id"], "opts": {"force_ignore_warnings": True}},
        expected_param_keys=("profile_id",),
    )


def test_update_or_assign_proxy_on_trashed_profile_blocked(cfm_session) -> None:
    """T2-037 (F015, ProfileInTrash): Updating or assigning proxy to a trashed profile returns ProfileInTrash."""
    px = seed_proxy(cfm_session, name="TrPx", protocol="http", host="127.0.0.1", port=8837)
    prof = cfm_session.call("create_profile", {"name": "TrashedNoEdit"})["profile"]
    cfm_session.call("move_profile_to_trash", {"id": prof["id"]})
    cfm_session.call_expect_error("update_profile", "PROFILE_IN_TRASH", {"id": prof["id"], "req": {"name": "Nope"}}, expected_param_keys=("profile_id",))
    cfm_session.call_expect_error("assign_profile_proxy", "PROFILE_IN_TRASH", {"profile_id": prof["id"], "proxy_id": px["id"]}, expected_param_keys=("profile_id",))


def test_stop_idle_profile_returns_profile_not_running(cfm_session, isolated_data_root: Path, tmp_path: Path) -> None:
    """T2-038 (F030, ProfileNotRunning): Stopping an idle profile (never started or already stopped) returns ProfileNotRunning."""
    seed_active_kernel(cfm_session, tmp_path)
    prof = cfm_session.call("create_profile", {"name": "NeverStarted"})["profile"]
    cfm_session.call_expect_error("stop_profile", "PROFILE_NOT_RUNNING", {"id": prof["id"]}, expected_param_keys=("profile_id",))
    launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    cfm_session.call("stop_profile", {"id": prof["id"]})
    cfm_session.call_expect_error("stop_profile", "PROFILE_NOT_RUNNING", {"id": prof["id"]}, expected_param_keys=("profile_id",))


def test_trash_30_day_exact_boundary_29d23h_kept_vs_30d_purged(cfm_session, isolated_data_root: Path) -> None:
    """T2-039 (F015): 29d23h trashed profile is kept while 30d+1s trashed profile is purged."""
    p_keep = cfm_session.call("create_profile", {"name": "Keep29d23h"})["profile"]
    p_purge = cfm_session.call("create_profile", {"name": "Purge30d1s"})["profile"]
    cfm_session.call("move_profile_to_trash", {"id": p_keep["id"]})
    cfm_session.call("move_profile_to_trash", {"id": p_purge["id"]})

    now_ms = int(time.time() * 1000)
    thirty_d = 30 * 86_400_000
    conn = sqlite3.connect(str(isolated_data_root / "db" / "manager.db"))
    try:
        conn.execute("UPDATE profiles SET deleted_at = ? WHERE id = ?", (now_ms - (thirty_d - 3_600_000), p_keep["id"]))
        conn.execute("UPDATE profiles SET deleted_at = ? WHERE id = ?", (now_ms - (thirty_d + 1_000), p_purge["id"]))
        conn.commit()
    finally:
        conn.close()

    cfm_session.call("cleanup_expired_trash")
    ids = [i["profile"]["id"] for i in cfm_session.call("list_trash_profiles")]
    assert ids == [p_keep["id"]]
    assert (isolated_data_root / "trash" / p_keep["id"]).is_dir()
    assert not (isolated_data_root / "trash" / p_purge["id"]).exists()


def test_restore_non_trashed_or_missing_profile_error(cfm_session) -> None:
    """T2-040 (F015, ProfileNotFound): Restoring missing or active (non-trashed) profile fails cleanly without corrupting active."""
    active = cfm_session.call("create_profile", {"name": "ActiveNotTrashed"})["profile"]
    cfm_session.call_expect_error("restore_trash_profile", "PROFILE_NOT_FOUND", {"id": "00000000-0000-4000-8000-000000000240"}, expected_param_keys=("profile_id",))
    resp = cfm_session.call_raw("restore_trash_profile", {"id": active["id"]})
    assert resp.ok is False and resp.error is not None
    assert any(p["id"] == active["id"] for p in cfm_session.call("list_profiles", {"filter": {}}))


def test_purge_active_non_trashed_profile_blocked(cfm_session, isolated_data_root: Path) -> None:
    """T2-041 (F015): purge_trash_profile rejects an active (non-trashed) profile leaving its files & DB row intact."""
    active = cfm_session.call("create_profile", {"name": "CannotPurgeActive"})["profile"]
    resp = cfm_session.call_raw("purge_trash_profile", {"id": active["id"]})
    assert resp.ok is False and resp.error is not None
    assert (isolated_data_root / "profiles" / active["id"]).is_dir()
    assert any(p["id"] == active["id"] for p in cfm_session.call("list_profiles", {"filter": {}}))


def test_group_delete_with_mixed_active_and_trashed_profiles(cfm_session) -> None:
    """T2-042 (F014, F015): Deleting group assigned to active + trashed profiles sets group_id=null on both."""
    grp = cfm_session.call("upsert_group", {"name": "MixedGrp"})
    p_act = cfm_session.call("create_profile", {"name": "ActInGrp", "group_id": grp["id"]})["profile"]
    p_tr = cfm_session.call("create_profile", {"name": "TrInGrp", "group_id": grp["id"]})["profile"]
    cfm_session.call("move_profile_to_trash", {"id": p_tr["id"]})

    cfm_session.call("delete_group", {"id": grp["id"]})
    d_act = cfm_session.call("get_profile_detail", {"id": p_act["id"]})
    p_act_obj = d_act.get("profile", d_act)
    assert "group_id" in p_act_obj and p_act_obj["group_id"] is None
    cfm_session.call("restore_trash_profile", {"id": p_tr["id"]})
    d_tr = cfm_session.call("get_profile_detail", {"id": p_tr["id"]})
    p_tr_obj = d_tr.get("profile", d_tr)
    assert "group_id" in p_tr_obj and p_tr_obj["group_id"] is None


@pytest.mark.slow
def test_profile_105_local_profiles_zero_cap_and_fast_search(cfm_session) -> None:
    """T2-043 (F002, F013): Creating 105 profiles proves zero 10/50/100 artificial cap and exact search retrieval."""
    for i in range(1, 106):
        cfm_session.call("create_profile", {"name": f"Profile-{i:03d}"})
    assert len(cfm_session.call("list_profiles", {"filter": {}})) == 105
    hits = cfm_session.call("list_profiles", {"filter": {"search": "Profile-105"}})
    assert len(hits) == 1 and hits[0]["name"] == "Profile-105"


def test_profile_unicode_cjk_emoji_names_and_notes_round_trip(cfm_session) -> None:
    """T2-044 (F013): SQL-injection-like CJK/Emoji names & notes round-trip safely and remain searchable."""
    tricky = "谷歌账号🦊 ' OR 1=1 --"
    prof = cfm_session.call("create_profile", {"name": tricky, "notes": tricky})["profile"]
    hits = cfm_session.call("list_profiles", {"filter": {"search": "谷歌账号🦊"}})
    assert [h["id"] for h in hits] == [prof["id"]]
    assert hits[0]["name"] == tricky


def test_account_empty_service_label_or_invalid_totp_digits_rejected(cfm_session) -> None:
    """T2-045 (F016, ValidationFailed): Empty service_label or invalid totp_digits/period returns ValidationFailed."""
    prof = cfm_session.call("create_profile", {"name": "AccVal"})["profile"]
    for bad in (
        {"service_label": "", "username_or_email": "a@b.c"},
        {"service_label": "G", "username_or_email": "a@b.c", "totp_secret": "JBSWY3DPEHPK3PXP", "totp_digits": 7},
        {"service_label": "G", "username_or_email": "a@b.c", "totp_secret": "JBSWY3DPEHPK3PXP", "totp_period": 0},
    ):
        cfm_session.call_expect_error(
            "upsert_profile_account",
            "VALIDATION_FAILED",
            {"profile_id": prof["id"], **bad},
            expected_param_keys=("field", "reason"),
        )


def test_trash_move_when_browser_dir_missing_graceful_handling(cfm_session, isolated_data_root: Path) -> None:
    """T2-046 (F015): Manually deleting profiles/<uuid> before trash & purge still succeeds cleanly without panic."""
    prof = cfm_session.call("create_profile", {"name": "MissingDirTrash"})["profile"]
    shutil.rmtree(isolated_data_root / "profiles" / prof["id"])
    cfm_session.call("move_profile_to_trash", {"id": prof["id"]})
    assert any(i["profile"]["id"] == prof["id"] for i in cfm_session.call("list_trash_profiles"))
    cfm_session.call("purge_trash_profile", {"id": prof["id"]})
    assert all(i["profile"]["id"] != prof["id"] for i in cfm_session.call("list_trash_profiles"))

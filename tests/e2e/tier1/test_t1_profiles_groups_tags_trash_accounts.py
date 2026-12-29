"""Tier 1 Module 1.2: Profiles, Groups, Tags, Soft-Delete Trash, and Profile Accounts/2FA.

Tests T1-029 through T1-054 (26 tests) covering F013-F016.
"""

from __future__ import annotations

import json
import sqlite3
import time
import uuid
from pathlib import Path

import pytest

from fixtures.rfc6238_vectors import CANONICAL_B32_SECRET, VALID_OTPAUTH_URIS, verify_live_totp_code
from harness.fs_sqlite import query_manager_db
from harness.scenarios import browser_data_dir, launch_and_capture, seed_active_kernel

pytestmark = pytest.mark.tier1


def test_profile_create_minimal_defaults_and_browser_dir(cfm_session, isolated_data_root: Path) -> None:
    """T1-029 (F013): Minimal create_profile assigns UUIDv4, defaults, pinned fingerprint, and browser_data dir."""
    prof = cfm_session.call("create_profile", {"name": "Personal Gmail"})["profile"]
    parsed_uuid = uuid.UUID(prof["id"])
    assert parsed_uuid.version == 4
    assert prof["ubo_enabled"] is True
    assert prof["launch_count"] == 0
    assert prof["last_used_at"] is None
    assert prof["deleted_at"] is None
    assert prof["revision"] == 1

    detail = cfm_session.call("get_profile_detail", {"id": prof["id"]})
    assert detail["fingerprint"] is not None
    assert browser_data_dir(isolated_data_root, prof["id"]).is_dir()


def test_profile_create_full_fields_and_get_detail(cfm_session) -> None:
    """T1-030 (F013): Full optional fields (group, tag, proxy, startup_urls, notes, badge, color, ubo, kernel) persist verbatim."""
    grp = cfm_session.call("upsert_group", {"name": "FullGroup", "color": "#2563EB", "sort_order": 1})
    tag = cfm_session.call("upsert_tag", {"name": "FullTag", "color": "#16A34A"})
    px = cfm_session.call("upsert_proxy", {"name": "FullPx", "protocol": "http", "host": "127.0.0.1", "port": 8081})
    prof = cfm_session.call(
        "create_profile",
        {
            "name": "Full Profile",
            "group_id": grp["id"],
            "tag_ids": [tag["id"]],
            "proxy_id": px["id"],
            "startup_urls": ["https://mail.google.com", "https://ads.google.com"],
            "notes": "Primary client account",
            "status_badge": "Warmup",
            "color": "#F59E0B",
            "ubo_enabled": False,
            "kernel_version": "159.0-beta.43",
        },
    )["profile"]
    detail = cfm_session.call("get_profile_detail", {"id": prof["id"]})
    p = detail["profile"]
    assert p["name"] == "Full Profile"
    assert p["group_id"] == grp["id"]
    assert p["proxy_id"] == px["id"]
    assert p["startup_urls"] == ["https://mail.google.com", "https://ads.google.com"]
    assert p["notes"] == "Primary client account"
    assert p["status_badge"] == "Warmup"
    assert p["color"] == "#F59E0B"
    assert p["ubo_enabled"] is False
    assert p["kernel_version"] == "159.0-beta.43"


def test_profile_update_metadata_increments_revision_and_updated_at(cfm_session) -> None:
    """T1-031 (F013): update_profile mutates metadata, increments revision, and keeps pinned hardware intact."""
    prof = cfm_session.call("create_profile", {"name": "BeforeUpdate"})["profile"]
    d1 = cfm_session.call("get_profile_detail", {"id": prof["id"]})
    hw_before = d1["fingerprint"]["hardware"]

    updated = cfm_session.call(
        "update_profile",
        {
            "id": prof["id"],
            "req": {
                "name": "AfterUpdate",
                "notes": "Updated notes",
                "startup_urls": ["https://calendar.google.com"],
                "status_badge": "Active",
                "color": "#10B981",
                "ubo_enabled": False,
            },
        },
    )["profile"]
    assert updated["revision"] == 2
    assert updated["updated_at"] >= prof["created_at"]
    assert updated["name"] == "AfterUpdate"
    assert updated["ubo_enabled"] is False

    d2 = cfm_session.call("get_profile_detail", {"id": prof["id"]})
    assert d2["fingerprint"]["hardware"] == hw_before


def test_profile_list_all_excludes_trashed(cfm_session) -> None:
    """T1-032 (F013, F015): list_profiles excludes soft-deleted profiles moved to Trash."""
    p1 = cfm_session.call("create_profile", {"name": "Keep-1"})["profile"]
    p2 = cfm_session.call("create_profile", {"name": "Keep-2"})["profile"]
    p3 = cfm_session.call("create_profile", {"name": "Trash-3"})["profile"]
    cfm_session.call("move_profile_to_trash", {"id": p3["id"]})

    listed = cfm_session.call("list_profiles", {"filter": {}})
    ids = {item["id"] for item in listed}
    assert ids == {p1["id"], p2["id"]}


def test_profile_search_by_name_notes_email_and_tag(cfm_session) -> None:
    """T1-033 (F013, F016): Case-insensitive search matches profile name, notes, account email, and tag name."""
    t_vip = cfm_session.call("upsert_tag", {"name": "SpecialTagToken"})
    p1 = cfm_session.call("create_profile", {"name": "AlphaNameToken", "notes": "ordinary"})["profile"]
    p2 = cfm_session.call("create_profile", {"name": "BetaProf", "notes": "Contains SecretNoteToken here"})["profile"]
    p3 = cfm_session.call("create_profile", {"name": "GammaProf", "tag_ids": [t_vip["id"]]})["profile"]
    cfm_session.call(
        "upsert_profile_account",
        {"profile_id": p3["id"], "service_label": "Google", "username_or_email": "UniqueEmailToken@gmail.com"},
    )

    for query, expected_id in (
        ("alphanametoken", p1["id"]),
        ("secretnoteToken", p2["id"]),
        ("uniqueemailtoken@gmail.com", p3["id"]),
        ("specialtagtoken", p3["id"]),
    ):
        res = cfm_session.call("list_profiles", {"filter": {"search": query}})
        assert [r["id"] for r in res] == [expected_id], f"Search {query!r} expected [{expected_id}], got {res!r}"


def test_profile_filter_by_group_tag_and_runtime_status(cfm_session, isolated_data_root: Path, tmp_path: Path) -> None:
    """T1-034 (F013, F014): list_profiles accurately filters by group_id, tag_id, combined, and runtime status."""
    seed_active_kernel(cfm_session, tmp_path)
    g1 = cfm_session.call("upsert_group", {"name": "G1"})
    g2 = cfm_session.call("upsert_group", {"name": "G2"})
    t1 = cfm_session.call("upsert_tag", {"name": "T1"})
    t2 = cfm_session.call("upsert_tag", {"name": "T2"})

    p1 = cfm_session.call("create_profile", {"name": "P1", "group_id": g1["id"], "tag_ids": [t1["id"]]})["profile"]
    p2 = cfm_session.call("create_profile", {"name": "P2", "group_id": g1["id"], "tag_ids": [t2["id"]]})["profile"]
    p3 = cfm_session.call("create_profile", {"name": "P3", "group_id": g2["id"], "tag_ids": [t1["id"]]})["profile"]

    assert {r["id"] for r in cfm_session.call("list_profiles", {"filter": {"group_id": g1["id"]}})} == {p1["id"], p2["id"]}
    assert {r["id"] for r in cfm_session.call("list_profiles", {"filter": {"tag_id": t1["id"]}})} == {p1["id"], p3["id"]}
    assert {r["id"] for r in cfm_session.call("list_profiles", {"filter": {"group_id": g1["id"], "tag_id": t1["id"]}})} == {p1["id"]}

    launch_and_capture(cfm_session, isolated_data_root, p1["id"])
    try:
        running = cfm_session.call("list_profiles", {"filter": {"runtime_status": "running"}})
        assert [r["id"] for r in running] == [p1["id"]]
    finally:
        cfm_session.call("stop_profile", {"id": p1["id"]})


def test_profile_unlimited_local_creation_25_profiles(cfm_session) -> None:
    """T1-035 (F002, F013): Creating 25 local profiles succeeds with unique UUIDs and zero limits."""
    ids = [cfm_session.call("create_profile", {"name": f"Local-{i:02d}"})["profile"]["id"] for i in range(25)]
    assert len(set(ids)) == 25
    assert len(cfm_session.call("list_profiles", {"filter": {}})) == 25


def test_group_crud_create_list_counts_sort_order(cfm_session) -> None:
    """T1-036 (F014): Groups sort by sort_order and count active profiles only (excluding trashed)."""
    g_b = cfm_session.call("upsert_group", {"name": "Second", "color": "#222222", "sort_order": 20})
    g_a = cfm_session.call("upsert_group", {"name": "First", "color": "#111111", "sort_order": 10})
    g_c = cfm_session.call("upsert_group", {"name": "Third", "color": "#333333", "sort_order": 30})

    cfm_session.call("create_profile", {"name": "InFirst1", "group_id": g_a["id"]})
    p_trash = cfm_session.call("create_profile", {"name": "InFirstTrash", "group_id": g_a["id"]})["profile"]
    cfm_session.call("move_profile_to_trash", {"id": p_trash["id"]})

    groups = cfm_session.call("list_groups")
    assert [g["group"]["id"] for g in groups] == [g_a["id"], g_b["id"], g_c["id"]]
    assert groups[0]["profile_count"] == 1


def test_group_rename_and_recolor_preserves_members(cfm_session) -> None:
    """T1-037 (F014): Updating a group preserves UUID and member profile assignments while incrementing revision."""
    grp = cfm_session.call("upsert_group", {"name": "OldGroup", "color": "#000000", "sort_order": 1})
    p1 = cfm_session.call("create_profile", {"name": "M1", "group_id": grp["id"]})["profile"]
    p2 = cfm_session.call("create_profile", {"name": "M2", "group_id": grp["id"]})["profile"]

    updated = cfm_session.call("upsert_group", {"id": grp["id"], "name": "NewGroup", "color": "#FFFFFF", "sort_order": 1})
    assert updated["id"] == grp["id"]
    assert updated["revision"] == grp["revision"] + 1
    members = cfm_session.call("list_profiles", {"filter": {"group_id": grp["id"]}})
    assert {m["id"] for m in members} == {p1["id"], p2["id"]}


def test_group_delete_sets_profile_group_id_null(cfm_session) -> None:
    """T1-038 (F014): Deleting a group preserves member profiles with group_id = null (ON DELETE SET NULL)."""
    grp = cfm_session.call("upsert_group", {"name": "ToDelete"})
    p1 = cfm_session.call("create_profile", {"name": "Survive1", "group_id": grp["id"]})["profile"]
    p2 = cfm_session.call("create_profile", {"name": "Survive2", "group_id": grp["id"]})["profile"]

    cfm_session.call("delete_group", {"id": grp["id"]})
    assert all(g["group"]["id"] != grp["id"] for g in cfm_session.call("list_groups"))
    for pid in (p1["id"], p2["id"]):
        detail = cfm_session.call("get_profile_detail", {"id": pid})
        p = detail["profile"]
        assert p["group_id"] is None


def test_tag_crud_create_list_update_and_mn_binding(cfm_session, isolated_data_root: Path) -> None:
    """T1-039 (F014): M:N tag CRUD and binding persists cleanly in profile_tags."""
    t1 = cfm_session.call("upsert_tag", {"name": "Tier1", "color": "#111111"})
    t2 = cfm_session.call("upsert_tag", {"name": "Warmup", "color": "#222222"})
    t3 = cfm_session.call("upsert_tag", {"name": "EU", "color": "#333333"})
    p1 = cfm_session.call("create_profile", {"name": "Tagged1", "tag_ids": [t1["id"], t2["id"]]})["profile"]
    p2 = cfm_session.call("create_profile", {"name": "Tagged2", "tag_ids": [t2["id"], t3["id"]]})["profile"]

    tags = cfm_session.call("list_tags")
    assert {t["tag"]["id"] for t in tags} == {t1["id"], t2["id"], t3["id"]}
    rows = query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT profile_id, tag_id FROM profile_tags")
    assert len(rows) == 4
    d1 = cfm_session.call("get_profile_detail", {"id": p1["id"]})
    d2 = cfm_session.call("get_profile_detail", {"id": p2["id"]})
    assert len(d1["tags"]) == 2
    assert len(d2["tags"]) == 2


def test_tag_delete_cleans_profile_tags_without_deleting_profiles(cfm_session, isolated_data_root: Path) -> None:
    """T1-040 (F014): Deleting a tag cascades profile_tags links while preserving profiles and remaining tags."""
    t1 = cfm_session.call("upsert_tag", {"name": "DelTag"})
    t2 = cfm_session.call("upsert_tag", {"name": "KeepTag"})
    p1 = cfm_session.call("create_profile", {"name": "TP1", "tag_ids": [t1["id"], t2["id"]]})["profile"]
    p2 = cfm_session.call("create_profile", {"name": "TP2", "tag_ids": [t1["id"]]})["profile"]

    cfm_session.call("delete_tag", {"id": t1["id"]})
    assert all(t["tag"]["id"] != t1["id"] for t in cfm_session.call("list_tags"))
    rows = query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT profile_id, tag_id FROM profile_tags")
    assert rows == [(p1["id"], t2["id"])]
    assert {r["id"] for r in cfm_session.call("list_profiles", {"filter": {}})} == {p1["id"], p2["id"]}


def test_trash_move_profile_moves_directory_and_sets_deleted_at(cfm_session, isolated_data_root: Path) -> None:
    """T1-041 (F015): move_profile_to_trash relocates profiles/<uuid> -> trash/<uuid> and sets deleted_at."""
    prof = cfm_session.call("create_profile", {"name": "TrashMe"})["profile"]
    sentinel = browser_data_dir(isolated_data_root, prof["id"]) / "sentinel.txt"
    sentinel.write_text("keep-in-trash", encoding="utf-8")

    cfm_session.call("move_profile_to_trash", {"id": prof["id"]})
    assert not (isolated_data_root / "profiles" / prof["id"]).exists()
    trashed_sentinel = isolated_data_root / "trash" / prof["id"] / "browser_data" / "sentinel.txt"
    assert trashed_sentinel.is_file() and trashed_sentinel.read_text(encoding="utf-8") == "keep-in-trash"
    rows = query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT deleted_at FROM profiles WHERE id = ?", (prof["id"],))
    assert rows[0][0] is not None


def test_trash_list_shows_30_day_retention_countdown(cfm_session) -> None:
    """T1-042 (F015): list_trash_profiles includes deleted_at and 30-day remaining retention countdown."""
    prof = cfm_session.call("create_profile", {"name": "CountdownProf"})["profile"]
    cfm_session.call("move_profile_to_trash", {"id": prof["id"]})
    items = cfm_session.call("list_trash_profiles")
    entry = next(i for i in items if i["profile"]["id"] == prof["id"])
    assert entry["deleted_at"] is not None
    assert 29 <= int(entry["days_remaining"]) <= 30


def test_trash_restore_profile_moves_directory_back_and_reactivates(cfm_session, isolated_data_root: Path) -> None:
    """T1-043 (F015): restore_trash_profile moves trash/<uuid> -> profiles/<uuid> and clears deleted_at."""
    prof = cfm_session.call("create_profile", {"name": "RestoreMe"})["profile"]
    (browser_data_dir(isolated_data_root, prof["id"]) / "sentinel.txt").write_text("restored-ok", encoding="utf-8")
    cfm_session.call("move_profile_to_trash", {"id": prof["id"]})
    cfm_session.call("restore_trash_profile", {"id": prof["id"]})

    assert not (isolated_data_root / "trash" / prof["id"]).exists()
    assert (browser_data_dir(isolated_data_root, prof["id"]) / "sentinel.txt").read_text(encoding="utf-8") == "restored-ok"
    assert any(p["id"] == prof["id"] for p in cfm_session.call("list_profiles", {"filter": {}}))
    rows = query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT deleted_at FROM profiles WHERE id = ?", (prof["id"],))
    assert rows[0][0] is None


def test_trash_purge_profile_removes_db_cascade_and_disk(cfm_session, isolated_data_root: Path) -> None:
    """T1-044 (F015): purge_trash_profile deletes trash/<uuid> and cascades DB child rows."""
    tag = cfm_session.call("upsert_tag", {"name": "PurgeTag"})
    prof = cfm_session.call("create_profile", {"name": "PurgeMe", "tag_ids": [tag["id"]]})["profile"]
    cfm_session.call(
        "upsert_profile_account",
        {"profile_id": prof["id"], "service_label": "Google", "username_or_email": "p@ex.com", "secret_notes": "bye"},
    )
    cfm_session.call("move_profile_to_trash", {"id": prof["id"]})
    cfm_session.call("purge_trash_profile", {"id": prof["id"]})

    assert not (isolated_data_root / "trash" / prof["id"]).exists()
    db_path = isolated_data_root / "db" / "manager.db"
    for tbl, col in (
        ("profiles", "id"),
        ("profile_fingerprints", "profile_id"),
        ("profile_accounts", "profile_id"),
        ("profile_tags", "profile_id"),
    ):
        assert query_manager_db(db_path, f"SELECT COUNT(*) FROM {tbl} WHERE {col} = ?", (prof["id"],))[0][0] == 0


def test_trash_empty_trash_purges_all_trashed_keeps_active(cfm_session, isolated_data_root: Path) -> None:
    """T1-045 (F015): empty_trash removes all trashed profiles while leaving active profiles untouched."""
    active = cfm_session.call("create_profile", {"name": "StayActive"})["profile"]
    trashed = [cfm_session.call("create_profile", {"name": f"Trash-{i}"})["profile"] for i in range(3)]
    for p in trashed:
        cfm_session.call("move_profile_to_trash", {"id": p["id"]})

    cfm_session.call("empty_trash")
    assert cfm_session.call("list_trash_profiles") == []
    for p in trashed:
        assert not (isolated_data_root / "trash" / p["id"]).exists()
    assert (isolated_data_root / "profiles" / active["id"]).is_dir()
    assert [p["id"] for p in cfm_session.call("list_profiles", {"filter": {}})] == [active["id"]]


def test_trash_cleanup_expired_trash_purges_over_30_days(cfm_session, isolated_data_root: Path) -> None:
    """T1-046 (F015): cleanup_expired_trash purges profiles deleted >30 days ago and keeps newer ones."""
    p_old = cfm_session.call("create_profile", {"name": "Expired31d"})["profile"]
    p_new = cfm_session.call("create_profile", {"name": "Fresh5d"})["profile"]
    cfm_session.call("move_profile_to_trash", {"id": p_old["id"]})
    cfm_session.call("move_profile_to_trash", {"id": p_new["id"]})

    now_ms = int(time.time() * 1000)
    db_path = isolated_data_root / "db" / "manager.db"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("UPDATE profiles SET deleted_at = ? WHERE id = ?", (now_ms - 31 * 86_400_000, p_old["id"]))
        conn.execute("UPDATE profiles SET deleted_at = ? WHERE id = ?", (now_ms - 5 * 86_400_000, p_new["id"]))
        conn.commit()
    finally:
        conn.close()

    cfm_session.call("cleanup_expired_trash")
    remaining = [i["profile"]["id"] for i in cfm_session.call("list_trash_profiles")]
    assert remaining == [p_new["id"]]
    assert not (isolated_data_root / "trash" / p_old["id"]).exists()
    assert (isolated_data_root / "trash" / p_new["id"]).is_dir()


def test_account_create_multiple_per_profile_1_to_n(cfm_session) -> None:
    """T1-047 (F016): Single profile supports 1:N accounts with distinct services, notes, and TOTP params."""
    prof = cfm_session.call("create_profile", {"name": "MultiAcc"})["profile"]
    for svc, email in (("Google", "a@g.com"), ("Ads", "ads@g.com"), ("YouTube", "yt@g.com")):
        cfm_session.call(
            "upsert_profile_account",
            {
                "profile_id": prof["id"],
                "service_label": svc,
                "username_or_email": email,
                "secret_notes": f"note-{svc}",
                "totp_secret": CANONICAL_B32_SECRET,
            },
        )
    accs = cfm_session.call("list_profile_accounts", {"profile_id": prof["id"]})
    assert len(accs) == 3
    assert {a["service_label"] for a in accs} == {"Google", "Ads", "YouTube"}
    assert all(a["has_secret_notes"] is True and a["has_totp"] is True for a in accs)


def test_account_list_redacts_secrets_by_default(cfm_session) -> None:
    """T1-048 (F016): list_profile_accounts never returns plaintext secret notes or Base32 TOTP secret."""
    prof = cfm_session.call("create_profile", {"name": "RedactList"})["profile"]
    note_canary = "REDACT_NOTE_T1048"
    totp_canary = "JBSWY3DPEHPK3PXP"
    cfm_session.call(
        "upsert_profile_account",
        {
            "profile_id": prof["id"],
            "service_label": "Google",
            "username_or_email": "r@ex.com",
            "secret_notes": note_canary,
            "totp_secret": totp_canary,
        },
    )
    accs = cfm_session.call("list_profile_accounts", {"profile_id": prof["id"]})
    serialized = json.dumps(accs)
    assert note_canary not in serialized
    assert totp_canary not in serialized


def test_account_reveal_secret_notes_decrypts_exact_plaintext(cfm_session) -> None:
    """T1-049 (F016): reveal_account_secret_notes returns multiline UTF-8 + CJK secret notes verbatim."""
    prof = cfm_session.call("create_profile", {"name": "RevealCJK"})["profile"]
    multiline_note = "备用恢复码:\n1234-5678\n安全问题：第一只宠物🦊"
    acc = cfm_session.call(
        "upsert_profile_account",
        {
            "profile_id": prof["id"],
            "service_label": "Google",
            "username_or_email": "cjk@ex.com",
            "secret_notes": multiline_note,
        },
    )
    assert cfm_session.call("reveal_account_secret_notes", {"account_id": acc["id"]}) == multiline_note


def test_account_update_preserves_or_rotates_secrets(cfm_session) -> None:
    """T1-050 (F016): Metadata-only account update preserves encrypted secrets; explicit secret rotates cleanly."""
    prof = cfm_session.call("create_profile", {"name": "RotateAcc"})["profile"]
    acc = cfm_session.call(
        "upsert_profile_account",
        {
            "profile_id": prof["id"],
            "service_label": "Google",
            "username_or_email": "old@ex.com",
            "secret_notes": "original-secret",
            "totp_secret": CANONICAL_B32_SECRET,
        },
    )
    # Metadata-only update (omit secret_notes / totp_secret)
    cfm_session.call(
        "upsert_profile_account",
        {
            "id": acc["id"],
            "profile_id": prof["id"],
            "service_label": "Google Ads",
            "username_or_email": "new@ex.com",
        },
    )
    assert cfm_session.call("reveal_account_secret_notes", {"account_id": acc["id"]}) == "original-secret"

    # Explicit rotation
    cfm_session.call(
        "upsert_profile_account",
        {
            "id": acc["id"],
            "profile_id": prof["id"],
            "service_label": "Google Ads",
            "username_or_email": "new@ex.com",
            "secret_notes": "rotated-secret",
        },
    )
    assert cfm_session.call("reveal_account_secret_notes", {"account_id": acc["id"]}) == "rotated-secret"


def test_account_delete_removes_only_target_account(cfm_session) -> None:
    """T1-051 (F016): delete_profile_account deletes only target account leaving sibling accounts intact."""
    prof = cfm_session.call("create_profile", {"name": "DelAcc"})["profile"]
    a1 = cfm_session.call("upsert_profile_account", {"profile_id": prof["id"], "service_label": "S1", "username_or_email": "1@ex.com"})
    a2 = cfm_session.call("upsert_profile_account", {"profile_id": prof["id"], "service_label": "S2", "username_or_email": "2@ex.com"})
    cfm_session.call("delete_profile_account", {"account_id": a1["id"]})
    remaining = cfm_session.call("list_profile_accounts", {"profile_id": prof["id"]})
    assert [a["id"] for a in remaining] == [a2["id"]]


def test_account_batch_totp_codes_for_multiple_profiles(cfm_session) -> None:
    """T1-052 (F016, F011): get_profile_totp_codes returns live codes for profiles with TOTP and omits/nulls without."""
    p1 = cfm_session.call("create_profile", {"name": "Totp1"})["profile"]
    p2 = cfm_session.call("create_profile", {"name": "Totp2"})["profile"]
    p3 = cfm_session.call("create_profile", {"name": "NoTotp"})["profile"]
    cfm_session.call("upsert_profile_account", {"profile_id": p1["id"], "service_label": "G1", "username_or_email": "1@e.c", "totp_secret": CANONICAL_B32_SECRET})
    cfm_session.call("upsert_profile_account", {"profile_id": p2["id"], "service_label": "G2", "username_or_email": "2@e.c", "totp_secret": CANONICAL_B32_SECRET})

    resp = cfm_session.call("get_profile_totp_codes", {"profile_ids": [p1["id"], p2["id"], p3["id"]]})
    assert resp
    if isinstance(resp, dict):
        assert resp.get(p1["id"])
        assert resp.get(p2["id"])
        assert not resp.get(p3["id"])
    else:
        pids = {e["profile_id"] for e in resp}
        assert p1["id"] in pids and p2["id"] in pids and p3["id"] not in pids


def test_account_import_from_otpauth_uri_end_to_end(cfm_session) -> None:
    """T1-053 (F011, F016): Parsing otpauth:// URI -> upserting account -> live TOTP matches RFC 6238."""
    vec = VALID_OTPAUTH_URIS[0]
    parsed = cfm_session.call("parse_otpauth_uri", {"uri": vec["uri"]})
    prof = cfm_session.call("create_profile", {"name": "OtpAuthE2E"})["profile"]
    cfm_session.call(
        "upsert_profile_account",
        {
            "profile_id": prof["id"],
            "service_label": parsed["issuer"],
            "username_or_email": parsed["account_name"],
            "totp_secret": parsed["secret_base32"],
            "totp_digits": parsed["digits"],
            "totp_period": parsed["period"],
            "totp_algorithm": parsed["algorithm"],
        },
    )
    now = int(time.time())
    resp = cfm_session.call("get_profile_totp_codes", {"profile_ids": [prof["id"]]})
    entry = (resp[prof["id"]][0] if isinstance(resp[prof["id"]], list) else resp[prof["id"]]) if isinstance(resp, dict) else resp[0]
    assert verify_live_totp_code(
        entry["code"],
        vec["secret"],
        int(entry["remaining_seconds"]),
        period=vec["period"],
        digits=vec["digits"],
        algorithm=vec["algorithm"],
        now=now,
    )


def test_profile_trash_and_restore_preserves_accounts_and_totp(cfm_session) -> None:
    """T1-054 (F015, F016): Encrypted account notes and live TOTP survive full Trash -> Restore round-trip."""
    prof = cfm_session.call("create_profile", {"name": "TrashRestoreAcc"})["profile"]
    acc = cfm_session.call(
        "upsert_profile_account",
        {
            "profile_id": prof["id"],
            "service_label": "Google",
            "username_or_email": "tr@ex.com",
            "secret_notes": "survives-trash",
            "totp_secret": CANONICAL_B32_SECRET,
        },
    )
    cfm_session.call("move_profile_to_trash", {"id": prof["id"]})
    cfm_session.call("restore_trash_profile", {"id": prof["id"]})

    assert cfm_session.call("reveal_account_secret_notes", {"account_id": acc["id"]}) == "survives-trash"
    now = int(time.time())
    resp = cfm_session.call("get_profile_totp_codes", {"profile_ids": [prof["id"]]})
    entry = (resp[prof["id"]][0] if isinstance(resp[prof["id"]], list) else resp[prof["id"]]) if isinstance(resp, dict) else resp[0]
    assert verify_live_totp_code(entry["code"], CANONICAL_B32_SECRET, int(entry["remaining_seconds"]), now=now)

"""Tier 4 Scenario T4-07: SIGKILL Crash Self-Healing, 7-Backup Rotation & 30-Day Trash Lifecycle.

Features: F007, F015, F029, F030.
"""

from __future__ import annotations

import fcntl
import os
import signal
import sqlite3
import time
from pathlib import Path

import pytest

from harness.fs_sqlite import inspect_manager_db, query_manager_db
from harness.scenarios import launch_and_capture, seed_active_kernel

pytestmark = [pytest.mark.tier4, pytest.mark.slow]


def test_t4_07_crash_recovery_backup_and_trash_lifecycle(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T4-07: Active dual lease -> SIGKILL -> 9 backups pruned to 7 -> auto-heal relaunch -> running trash guard -> restore -> 31d auto-expiry -> purge -> empty trash."""
    seed_active_kernel(cfm_session, tmp_path)
    pa = cfm_session.call("create_profile", {"name": "CrashProfA"})["profile"]
    cap1 = launch_and_capture(cfm_session, isolated_data_root, pa["id"])

    db_path = isolated_data_root / "db" / "manager.db"
    lock_path = isolated_data_root / "profiles" / pa["id"] / "profile.lock"
    assert query_manager_db(db_path, "SELECT COUNT(*) FROM profile_leases WHERE profile_id = ?", (pa["id"],))[0][0] == 1
    with lock_path.open("r+b") as fh:
        with pytest.raises(BlockingIOError):
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    # Hard-kill browser via SIGKILL
    os.kill(int(cap1["pid"]), signal.SIGKILL)
    cfm_session.wait_for_event(
        "onigiri://profile-status-changed",
        lambda p: p.get("profile_id") == pa["id"] and p.get("status") in ("crashed", "idle"),
        timeout=8.0,
    )

    # Pre-seed 9 older timestamped backups -> create_db_backup_now prunes strictly to 7 newest & verifies integrity
    backup_dir = isolated_data_root / "db" / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    for i in range(1, 10):
        (backup_dir / f"manager-20260101-0000{i:02d}.db").write_bytes(b"seed-backup")

    cfm_session.call("create_db_backup_now")
    backup_files = sorted(backup_dir.glob("manager-*.db"))
    names = [f.name for f in backup_files]
    assert len(backup_files) == 7, f"Expected strictly 7 retained backups after pruning, got {names!r}"
    for old_i in range(1, 4):
        assert f"manager-20260101-0000{old_i:02d}.db" not in names
    assert inspect_manager_db(backup_files[-1]).integrity_check == "ok"

    # Relaunch proves zombie self-healing & increments launch_count
    cap2 = launch_and_capture(cfm_session, isolated_data_root, pa["id"])
    assert cap2["pid"] != cap1["pid"]
    d = cfm_session.call("get_profile_detail", {"id": pa["id"]})
    assert d.get("profile", d)["launch_count"] == 2

    # Trash while running blocked
    cfm_session.call_expect_error("move_profile_to_trash", "PROFILE_ALREADY_RUNNING", {"id": pa["id"]})
    cfm_session.call("stop_profile", {"id": pa["id"]})

    # Trash -> Restore -> Launchable
    cfm_session.call("move_profile_to_trash", {"id": pa["id"]})
    assert (isolated_data_root / "trash" / pa["id"]).is_dir()
    assert not (isolated_data_root / "profiles" / pa["id"]).exists()

    cfm_session.call("restore_trash_profile", {"id": pa["id"]})
    assert (isolated_data_root / "profiles" / pa["id"]).is_dir()
    launch_and_capture(cfm_session, isolated_data_root, pa["id"])
    cfm_session.call("stop_profile", {"id": pa["id"]})

    # Create B & C, trash all 3, backdate B by 31 days -> cleanup_expired_trash purges B only
    pb = cfm_session.call("create_profile", {"name": "TrashB"})["profile"]
    pc = cfm_session.call("create_profile", {"name": "TrashC"})["profile"]
    for p in (pa, pb, pc):
        cfm_session.call("move_profile_to_trash", {"id": p["id"]})

    now_ms = int(time.time() * 1000)
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("UPDATE profiles SET deleted_at = ? WHERE id = ?", (now_ms - 31 * 86_400_000, pb["id"]))
        conn.commit()
    finally:
        conn.close()

    cfm_session.call("cleanup_expired_trash")
    rem = {i["profile"]["id"] for i in cfm_session.call("list_trash_profiles")}
    assert rem == {pa["id"], pc["id"]}
    assert not (isolated_data_root / "trash" / pb["id"]).exists()

    cfm_session.call("purge_trash_profile", {"id": pa["id"]})
    assert [i["profile"]["id"] for i in cfm_session.call("list_trash_profiles")] == [pc["id"]]

    cfm_session.call("empty_trash")
    assert cfm_session.call("list_trash_profiles") == []
    assert not list((isolated_data_root / "trash").iterdir())

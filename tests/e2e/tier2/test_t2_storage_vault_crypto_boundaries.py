"""Tier 2 Module 2.1: Storage, DataRoot, SQLite, Backups, Vault, AEAD, TOTP & Log Redaction Boundaries.

Tests T2-001 through T2-026 (26 tests).
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path

import pytest

from fixtures.rfc6238_vectors import (
    CANONICAL_B32_SECRET,
    FORGIVING_B32_VARIANTS,
    INVALID_TOTP_SECRETS_AND_URIS,
    RFC6238_SEED_SHA256_B32,
    RFC6238_SEED_SHA512_B32,
    verify_live_totp_code,
)
from harness.cli_client import CfmCliClient
from harness.fs_sqlite import (
    assert_no_plaintext_secrets,
    assert_no_plaintext_secrets_in_text,
    assert_posix_mode_0600,
    query_manager_db,
)
from harness.scenarios import seed_active_kernel, seed_proxy
from mocks.geoip_server import MockGeoIpServer
from mocks.http_proxy import MockHttpProxy

pytestmark = pytest.mark.tier2


def test_portable_flag_beats_cfm_data_dir_and_cli_override(
    cfm_cli_bin: Path, portable_exe_dir: Path, isolated_xdg_home: Path, tmp_path: Path
) -> None:
    """T2-001 (F005, E01): <exe_dir>/portable.flag strictly beats both CFM_DATA_DIR and --data-dir."""
    other_env = tmp_path / "env_ignored"
    other_cli = tmp_path / "cli_ignored"
    client = CfmCliClient(cfm_cli_bin, data_dir=other_cli, exe_dir=portable_exe_dir, xdg_data_home=isolated_xdg_home)
    boot = client.exec("get_app_bootstrap", env={"CFM_DATA_DIR": str(other_env)})
    assert boot["runtime_mode"] == "portable"
    assert Path(boot["data_root"]).resolve() == (portable_exe_dir / "data").resolve()


def test_portable_data_dir_without_flag_beats_cfm_data_dir(
    cfm_cli_bin: Path, isolated_xdg_home: Path, tmp_path: Path
) -> None:
    """T2-002 (F005, E02): <exe_dir>/data/ directory (without portable.flag) still beats CFM_DATA_DIR."""
    exe_dir = tmp_path / "exe_dir_only"
    (exe_dir / "data").mkdir(parents=True)
    env_dir = tmp_path / "env_ignored2"
    client = CfmCliClient(cfm_cli_bin, exe_dir=exe_dir, xdg_data_home=isolated_xdg_home)
    boot = client.exec("get_app_bootstrap", env={"CFM_DATA_DIR": str(env_dir)}, omit_data_dir_flag=True)
    assert boot["runtime_mode"] == "portable"
    assert Path(boot["data_root"]).resolve() == (exe_dir / "data").resolve()


def test_data_root_unwritable_returns_structured_error(cfm_cli_bin: Path, isolated_xdg_home: Path, tmp_path: Path) -> None:
    """T2-003 (F005, DataRootUnwritable): Regular file blocking --data-dir returns DataRootUnwritable(path)."""
    blocker = tmp_path / "blocking_file"
    blocker.write_text("not a dir", encoding="utf-8")
    target = blocker / "sub_root"
    client = CfmCliClient(cfm_cli_bin, data_dir=target, xdg_data_home=isolated_xdg_home)
    client.exec_expect_error("get_app_bootstrap", "DATA_ROOT_UNWRITABLE", expected_param_keys=("path",))


def test_database_corrupt_file_returns_database_error(cfm_cli: CfmCliClient, isolated_data_root: Path) -> None:
    """T2-004 (F006, DatabaseError): Corrupt non-SQLite bytes in manager.db return structured DatabaseError."""
    db_dir = isolated_data_root / "db"
    db_dir.mkdir(parents=True, exist_ok=True)
    (db_dir / "manager.db").write_bytes(b"NOT_A_VALID_SQLITE_DATABASE_HEADER_99999" * 4)
    cfm_cli.exec_expect_error("list_profiles", "DATABASE_ERROR", {"filter": {}}, expected_param_keys=("operation",))


def test_database_migration_conflict_returns_migration_failed(cfm_cli: CfmCliClient, isolated_data_root: Path) -> None:
    """T2-005 (F006, DatabaseMigrationFailed): Pre-existing incompatible schema triggers DatabaseMigrationFailed(version)."""
    db_dir = isolated_data_root / "db"
    db_dir.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_dir / "manager.db"))
    try:
        conn.execute("CREATE TABLE profiles (bad INT)")
        conn.commit()
    finally:
        conn.close()
    cfm_cli.exec_expect_error("get_app_bootstrap", "DATABASE_MIGRATION_FAILED", expected_param_keys=("version",))


def test_backup_dir_unwritable_returns_backup_failed(cfm_cli: CfmCliClient, isolated_data_root: Path) -> None:
    """T2-006 (F007, BackupFailed): Replacing db/backups with regular file returns BackupFailed while keeping live DB healthy."""
    cfm_cli.exec("get_app_bootstrap")
    prof = cfm_cli.exec("create_profile", {"name": "SurviveBackupFail"})["profile"]
    backup_dir = isolated_data_root / "db" / "backups"
    for f in backup_dir.iterdir():
        f.unlink()
    backup_dir.rmdir()
    backup_dir.write_text("file blocking backup dir", encoding="utf-8")

    cfm_cli.exec_expect_error("create_db_backup_now", "BACKUP_FAILED", expected_param_keys=("reason",))
    # Live DB remains completely healthy
    assert any(p["id"] == prof["id"] for p in cfm_cli.exec("list_profiles", {"filter": {}}))


def test_backup_rotation_exceeding_seven_prunes_oldest_deterministically(cfm_session, isolated_data_root: Path) -> None:
    """T2-007 (F007): Pre-seeded 10 timestamped backups are pruned to strictly 7 newest on create_db_backup_now."""
    backup_dir = isolated_data_root / "db" / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    for i in range(1, 11):
        (backup_dir / f"manager-20260101-0000{i:02d}.db").write_bytes(b"seed")

    cfm_session.call("create_db_backup_now")
    remaining = sorted(p.name for p in backup_dir.glob("manager-*.db"))
    assert len(remaining) == 7
    for old_i in range(1, 5):
        assert f"manager-20260101-0000{old_i:02d}.db" not in remaining


def test_vault_corrupt_meta_json_returns_vault_corrupted(cfm_cli: CfmCliClient, isolated_data_root: Path) -> None:
    """T2-008 (F009, F010, VaultCorrupted): Truncated JSON in vault.meta.json returns VaultCorrupted(reason)."""
    (isolated_data_root / "vault.meta.json").write_text('{"mode":', encoding="utf-8")
    cfm_cli.exec_expect_error("get_vault_status", "VAULT_CORRUPTED", expected_param_keys=("reason",))


def test_vault_corrupt_key_wrong_length_returns_vault_corrupted(
    cfm_cli_bin: Path, portable_exe_dir: Path, isolated_xdg_home: Path
) -> None:
    """T2-009 (F009, VaultCorrupted): Truncated 10-byte vault.key in Portable mode returns VaultCorrupted(reason)."""
    client = CfmCliClient(cfm_cli_bin, exe_dir=portable_exe_dir, xdg_data_home=isolated_xdg_home)
    client.exec("get_vault_status", omit_data_dir_flag=True)
    (portable_exe_dir / "data" / "vault.key").write_bytes(b"\xaa" * 10)
    client.exec_expect_error("get_vault_status", "VAULT_CORRUPTED", expected_param_keys=("reason",), omit_data_dir_flag=True)


def test_vault_wrong_master_password_unlock_change_disable(cfm_session) -> None:
    """T2-010 (F010, E16, InvalidMasterPassword): Wrong password rejected across unlock, change, and disable."""
    cfm_session.call("enable_master_password", {"password": "RightPassword#1"})
    cfm_session.call_expect_error("change_master_password", "INVALID_MASTER_PASSWORD", {"current": "Wrong!", "next": "NewPass#2"})
    cfm_session.call_expect_error("disable_master_password", "INVALID_MASTER_PASSWORD", {"current": "Wrong!"})
    cfm_session.call("lock_vault")
    cfm_session.call_expect_error("unlock_vault", "INVALID_MASTER_PASSWORD", {"password": "Wrong!"})
    assert cfm_session.call("get_vault_status")["unlocked"] is False


def test_vault_empty_and_short_master_password_rejected(cfm_session) -> None:
    """T2-011 (F010, WeakMasterPassword): Empty/whitespace/short master passwords fail with WeakMasterPassword(min_length)."""
    for bad in ("", "   ", "123"):
        cfm_session.call_expect_error(
            "enable_master_password",
            "WEAK_MASTER_PASSWORD",
            {"password": bad},
            expected_param_keys=("min_length",),
        )
    cfm_session.call("enable_master_password", {"password": "StrongPass#2026"})
    cfm_session.call_expect_error(
        "change_master_password",
        "WEAK_MASTER_PASSWORD",
        {"current": "StrongPass#2026", "next": ""},
        expected_param_keys=("min_length",),
    )


def test_vault_locked_blocks_all_sensitive_operations(
    cfm_session, mock_http_proxy: MockHttpProxy, tmp_path: Path
) -> None:
    """T2-012 (F010, F016, F020, VaultLocked): Locked vault blocks reveal, TOTP, auth proxy upsert, secret account upsert, proxied launch."""
    seed_active_kernel(cfm_session, tmp_path)
    px = seed_proxy(cfm_session, name="LockPx", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username="u", password="p")
    prof = cfm_session.call("create_profile", {"name": "LockProf", "proxy_id": px["id"]})["profile"]
    acc = cfm_session.call(
        "upsert_profile_account",
        {"profile_id": prof["id"], "service_label": "Google", "username_or_email": "l@e.c", "secret_notes": "sec", "totp_secret": CANONICAL_B32_SECRET},
    )
    cfm_session.call("enable_master_password", {"password": "LockMaster#12"})
    cfm_session.call("lock_vault")

    cfm_session.call_expect_error("reveal_account_secret_notes", "VAULT_LOCKED", {"account_id": acc["id"]})
    cfm_session.call_expect_error("get_profile_totp_codes", "VAULT_LOCKED", {"profile_ids": [prof["id"]]})
    cfm_session.call_expect_error("upsert_proxy", "VAULT_LOCKED", {"name": "Blocked", "protocol": "http", "host": "127.0.0.1", "port": 9999, "username": "u", "password": "pw"})
    cfm_session.call_expect_error("upsert_profile_account", "VAULT_LOCKED", {"profile_id": prof["id"], "service_label": "S", "username_or_email": "x@y.z", "secret_notes": "s"})
    cfm_session.call_expect_error("launch_profile", "VAULT_LOCKED", {"id": prof["id"], "opts": {"force_ignore_warnings": True}})


def test_vault_locked_allows_non_secret_bootstrap_and_status(cfm_session) -> None:
    """T2-013 (F010): Locked vault still permits get_app_bootstrap and get_vault_status so UnlockGate can render."""
    cfm_session.call("enable_master_password", {"password": "GatePass#2026"})
    cfm_session.call("lock_vault")
    boot = cfm_session.call("get_app_bootstrap")
    vs = cfm_session.call("get_vault_status")
    assert boot["vault_status"]["unlocked"] is False
    assert vs["unlocked"] is False and vs["mode"] == "master_password"


@pytest.mark.slow
def test_vault_master_password_rewrap_100_secrets_no_row_reencryption(
    cfm_session, isolated_data_root: Path
) -> None:
    """T2-014 (F010, E16): Re-wrapping master password with 100 encrypted records changes zero DB BLOBs and runs fast."""
    prof = cfm_session.call("create_profile", {"name": "Scale100"})["profile"]
    for i in range(50):
        cfm_session.call("upsert_proxy", {"name": f"Px-{i}", "protocol": "http", "host": "127.0.0.1", "port": 10000 + i, "username": "u", "password": f"pw-{i}"})
        cfm_session.call(
            "upsert_profile_account",
            {"profile_id": prof["id"], "service_label": f"S-{i}", "username_or_email": f"u{i}@ex.com", "secret_notes": f"note-{i}", "totp_secret": CANONICAL_B32_SECRET},
        )
    cfm_session.call("enable_master_password", {"password": "ScaleOld#2026"})
    db_path = isolated_data_root / "db" / "manager.db"

    def _digest_all() -> str:
        h = hashlib.sha256()
        for r in query_manager_db(db_path, "SELECT id, hex(password_enc) FROM proxies ORDER BY id"):
            h.update(f"{r[0]}:{r[1]}\n".encode())
        for r in query_manager_db(db_path, "SELECT id, hex(secret_notes_enc), hex(totp_secret_enc) FROM profile_accounts ORDER BY id"):
            h.update(f"{r[0]}:{r[1]}:{r[2]}\n".encode())
        return h.hexdigest()

    h_before = _digest_all()
    t0 = time.monotonic()
    cfm_session.call("change_master_password", {"current": "ScaleOld#2026", "next": "ScaleNew#2026"})
    elapsed = time.monotonic() - t0
    assert _digest_all() == h_before
    assert elapsed < 15.0, f"DEK re-wrap took unexpectedly long ({elapsed:.2f}s)"


def test_aead_tampered_ciphertext_byte_returns_decryption_failed(cfm_session, isolated_data_root: Path) -> None:
    """T2-015 (F008, DecryptionFailed): Flipping 1 bit in AEAD ciphertext body returns DecryptionFailed."""
    prof = cfm_session.call("create_profile", {"name": "TamperCt"})["profile"]
    acc = cfm_session.call("upsert_profile_account", {"profile_id": prof["id"], "service_label": "G", "username_or_email": "a@b.c", "secret_notes": "authentic-payload"})
    db_path = isolated_data_root / "db" / "manager.db"
    conn = sqlite3.connect(str(db_path))
    try:
        blob = bytearray(conn.execute("SELECT secret_notes_enc FROM profile_accounts WHERE id = ?", (acc["id"],)).fetchone()[0])
        blob[26] ^= 0x01  # ciphertext body byte (after 1B ver + 24B nonce)
        conn.execute("UPDATE profile_accounts SET secret_notes_enc = ? WHERE id = ?", (bytes(blob), acc["id"]))
        conn.commit()
    finally:
        conn.close()

    cfm_session.call_expect_error("reveal_account_secret_notes", "DECRYPTION_FAILED", {"account_id": acc["id"]})


def test_aead_tampered_nonce_or_tag_or_truncated_blob_decryption_failed(cfm_session, isolated_data_root: Path) -> None:
    """T2-016 (F008, DecryptionFailed): Tampered nonce, tampered auth tag, and truncated BLOB all fail with DecryptionFailed."""
    prof = cfm_session.call("create_profile", {"name": "TamperAll"})["profile"]
    a_nonce = cfm_session.call("upsert_profile_account", {"profile_id": prof["id"], "service_label": "N", "username_or_email": "n@b.c", "secret_notes": "nonce-test"})
    a_tag = cfm_session.call("upsert_profile_account", {"profile_id": prof["id"], "service_label": "T", "username_or_email": "t@b.c", "secret_notes": "tag-test"})
    a_trunc = cfm_session.call("upsert_profile_account", {"profile_id": prof["id"], "service_label": "X", "username_or_email": "x@b.c", "secret_notes": "trunc-test"})

    conn = sqlite3.connect(str(isolated_data_root / "db" / "manager.db"))
    try:
        b1 = bytearray(conn.execute("SELECT secret_notes_enc FROM profile_accounts WHERE id = ?", (a_nonce["id"],)).fetchone()[0])
        b1[2] ^= 0x01
        conn.execute("UPDATE profile_accounts SET secret_notes_enc = ? WHERE id = ?", (bytes(b1), a_nonce["id"]))

        b2 = bytearray(conn.execute("SELECT secret_notes_enc FROM profile_accounts WHERE id = ?", (a_tag["id"],)).fetchone()[0])
        b2[-1] ^= 0x01
        conn.execute("UPDATE profile_accounts SET secret_notes_enc = ? WHERE id = ?", (bytes(b2), a_tag["id"]))

        b3 = bytes(conn.execute("SELECT secret_notes_enc FROM profile_accounts WHERE id = ?", (a_trunc["id"],)).fetchone()[0])[:10]
        conn.execute("UPDATE profile_accounts SET secret_notes_enc = ? WHERE id = ?", (b3, a_trunc["id"]))
        conn.commit()
    finally:
        conn.close()

    for aid in (a_nonce["id"], a_tag["id"], a_trunc["id"]):
        cfm_session.call_expect_error("reveal_account_secret_notes", "DECRYPTION_FAILED", {"account_id": aid})


def test_aead_wrong_version_byte_returns_decryption_failed(cfm_session, isolated_data_root: Path) -> None:
    """T2-017 (F008, DecryptionFailed): Mutating wire version byte 0x01 -> 0x99 fails with DecryptionFailed."""
    prof = cfm_session.call("create_profile", {"name": "BadVer"})["profile"]
    acc = cfm_session.call("upsert_profile_account", {"profile_id": prof["id"], "service_label": "G", "username_or_email": "v@b.c", "secret_notes": "ver-test"})
    conn = sqlite3.connect(str(isolated_data_root / "db" / "manager.db"))
    try:
        b = bytearray(conn.execute("SELECT secret_notes_enc FROM profile_accounts WHERE id = ?", (acc["id"],)).fetchone()[0])
        b[0] = 0x99
        conn.execute("UPDATE profile_accounts SET secret_notes_enc = ? WHERE id = ?", (bytes(b), acc["id"]))
        conn.commit()
    finally:
        conn.close()

    cfm_session.call_expect_error("reveal_account_secret_notes", "DECRYPTION_FAILED", {"account_id": acc["id"]})


def test_totp_forgiving_base32_spaces_lowercase_hyphens_unpadded(cfm_session) -> None:
    """T2-018 (F011, E18): Forgiving Base32 variants produce exact same RFC 6238 code as canonical secret."""
    for idx, variant in enumerate(FORGIVING_B32_VARIANTS):
        prof = cfm_session.call("create_profile", {"name": f"Forgive-{idx}"})["profile"]
        cfm_session.call(
            "upsert_profile_account",
            {"profile_id": prof["id"], "service_label": "Google", "username_or_email": f"f{idx}@g.c", "totp_secret": variant},
        )
        now = int(time.time())
        resp = cfm_session.call("get_profile_totp_codes", {"profile_ids": [prof["id"]]})
        entry = (resp[prof["id"]][0] if isinstance(resp[prof["id"]], list) else resp[prof["id"]]) if isinstance(resp, dict) else resp[0]
        assert verify_live_totp_code(entry["code"], CANONICAL_B32_SECRET, int(entry["remaining_seconds"]), now=now)


def test_totp_malformed_base32_and_bad_otpauth_uri_rejected(cfm_session) -> None:
    """T2-019 (F011, InvalidTotpSecret): Invalid Base32 and malformed/HOTP otpauth URIs return InvalidTotpSecret."""
    prof = cfm_session.call("create_profile", {"name": "BadTotp"})["profile"]
    cfm_session.call_expect_error(
        "upsert_profile_account",
        "INVALID_TOTP_SECRET",
        {"profile_id": prof["id"], "service_label": "G", "username_or_email": "x@y.z", "totp_secret": INVALID_TOTP_SECRETS_AND_URIS[0]},
    )
    for bad_uri in INVALID_TOTP_SECRETS_AND_URIS[1:]:
        cfm_session.call_expect_error("parse_otpauth_uri", "INVALID_TOTP_SECRET", {"uri": bad_uri})


def test_totp_rfc6238_sha1_sha256_sha512_parameter_boundaries(cfm_session) -> None:
    """T2-020 (F011, E18, ValidationFailed): Valid 6/8 digits & 15/30/60s pass; digits=7/0 and period=0 return ValidationFailed."""
    prof = cfm_session.call("create_profile", {"name": "TotpBounds"})["profile"]
    for digits, period, algo, sec in (
        (6, 15, "SHA1", CANONICAL_B32_SECRET),
        (8, 30, "SHA256", RFC6238_SEED_SHA256_B32),
        (8, 60, "SHA512", RFC6238_SEED_SHA512_B32),
    ):
        acc = cfm_session.call(
            "upsert_profile_account",
            {
                "profile_id": prof["id"],
                "service_label": f"{algo}-{digits}-{period}",
                "username_or_email": "b@ex.com",
                "totp_secret": sec,
                "totp_digits": digits,
                "totp_period": period,
                "totp_algorithm": algo,
            },
        )
        assert acc["totp_digits"] == digits and acc["totp_period"] == period

    for bad_params in (
        {"totp_digits": 7, "totp_period": 30},
        {"totp_digits": 0, "totp_period": 30},
        {"totp_digits": 6, "totp_period": 0},
    ):
        cfm_session.call_expect_error(
            "upsert_profile_account",
            "VALIDATION_FAILED",
            {
                "profile_id": prof["id"],
                "service_label": "Invalid",
                "username_or_email": "bad@ex.com",
                "totp_secret": CANONICAL_B32_SECRET,
                **bad_params,
            },
            expected_param_keys=("field", "reason"),
        )


def test_headless_linux_keyring_fallback_never_crashes(cfm_cli: CfmCliClient, isolated_data_root: Path) -> None:
    """T2-021 (F009, E24): With DBUS_SESSION_BUS_ADDRESS='', Installed mode uses 0o600 file fallback and survives restart."""
    with cfm_cli.session() as s1:
        prof = s1.call("create_profile", {"name": "Headless"})["profile"]
        acc = s1.call("upsert_profile_account", {"profile_id": prof["id"], "service_label": "G", "username_or_email": "h@e.c", "secret_notes": "headless-secret"})
    assert_posix_mode_0600(isolated_data_root / "vault.key")
    meta = json.loads((isolated_data_root / "vault.meta.json").read_text(encoding="utf-8"))
    assert meta.get("key_storage") == "file_fallback"

    with cfm_cli.session() as s2:
        assert s2.call("reveal_account_secret_notes", {"account_id": acc["id"]}) == "headless-secret"


def test_portable_seamless_sets_portable_unprotected_true_until_password_set(
    cfm_cli_bin: Path, portable_exe_dir: Path, isolated_xdg_home: Path
) -> None:
    """T2-022 (F009, F010, E17): Portable unprotected flag transitions true -> false (enable MP) -> true (disable MP)."""
    client = CfmCliClient(cfm_cli_bin, exe_dir=portable_exe_dir, xdg_data_home=isolated_xdg_home)
    with client.session(omit_data_dir_flag=True) as sess:
        assert sess.call("get_vault_status")["portable_unprotected"] is True
        sess.call("enable_master_password", {"password": "UsbProtect#22"})
        assert sess.call("get_vault_status")["portable_unprotected"] is False
        sess.call("disable_master_password", {"current": "UsbProtect#22"})
        assert sess.call("get_vault_status")["portable_unprotected"] is True


def test_log_redaction_under_rust_log_debug_and_error_paths(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_geoip: MockGeoIpServer
) -> None:
    """T2-023 (F012, E23): Under RUST_LOG=debug, failing proxy 407, bad TOTP, bad cookies, and wrong MP never leak secrets to logs."""
    c_pw = "DEBUG_CANARY_PROXY_PW_023"
    c_totp = "DEBUGCANARYTOTP023"
    c_cookie = "DEBUG_CANARY_COOKIE_023"
    c_mp = "DEBUG_CANARY_MASTER_PW_023"

    with MockHttpProxy(username="u", password="different_real_password") as px_srv:
        with cfm_cli.session(env={"RUST_LOG": "debug", "CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
            px = seed_proxy(sess, name="Fail407", protocol="http", host=px_srv.host, port=px_srv.port, username="u", password=c_pw)
            sess.call_expect_error("check_proxy", "PROXY_AUTH_FAILED", {"id": px["id"]})

            prof = sess.call("create_profile", {"name": "DebugProf"})["profile"]
            sess.call_expect_error("parse_otpauth_uri", "INVALID_TOTP_SECRET", {"uri": f"otpauth://totp/G:a@b?secret=0189{c_totp}"})
            sess.call_expect_error("import_profile_cookies", "INVALID_COOKIE_FORMAT", {"profile_id": prof["id"], "format": "json", "mode": "merge", "content": f'[{{"value":"{c_cookie}"}}]'})

            sess.call("enable_master_password", {"password": "RealMaster#023"})
            sess.call("lock_vault")
            sess.call_expect_error("unlock_vault", "INVALID_MASTER_PASSWORD", {"password": c_mp})

    all_canaries = [c_pw, c_totp, c_cookie, c_mp, "RealMaster#023"]
    assert_no_plaintext_secrets([isolated_data_root / "logs"], all_canaries, require_non_empty=True)
    assert_no_plaintext_secrets_in_text(sess.recent_stderr, all_canaries, context="T2-023 cfm-cli debug stderr")


def test_zero_plaintext_secrets_in_db_and_backups_after_checkpoint(cfm_session, isolated_data_root: Path) -> None:
    """T2-024 (F008, F007): Rotating proxy/account secrets + WAL checkpoint + multi-backup leaves zero old or new plaintext in DB, WAL/SHM, or any backup file."""
    orig_pw = "ORIG_PROXY_PW_CANARY_024"
    orig_note = "ORIG_NOTE_CANARY_024_RECOVERY"
    orig_totp = "JBSWY3DPEHPK3PXP"

    new_pw = "ROTATED_PROXY_PW_CANARY_024"
    new_note = "ROTATED_NOTE_CANARY_024_RECOVERY"
    new_totp = "MFRGGZDFMZTWQ2LK"

    # 1. Seed initial secrets and take backup #1
    px = cfm_session.call(
        "upsert_proxy",
        {"name": "BkPx", "protocol": "http", "host": "127.0.0.1", "port": 8724, "username": "u", "password": orig_pw},
    )
    prof = cfm_session.call("create_profile", {"name": "BkProf"})["profile"]
    acc = cfm_session.call(
        "upsert_profile_account",
        {
            "profile_id": prof["id"],
            "service_label": "G",
            "username_or_email": "bk@e.c",
            "secret_notes": orig_note,
            "totp_secret": orig_totp,
        },
    )
    t_bk1 = int(time.time())
    cfm_session.call("create_db_backup_now")

    # 2. Rotate BOTH proxy password and account secret notes + TOTP in place
    cfm_session.call(
        "upsert_proxy",
        {
            "id": px["id"],
            "name": "BkPx",
            "protocol": "http",
            "host": "127.0.0.1",
            "port": 8724,
            "username": "u",
            "password": new_pw,
        },
    )
    cfm_session.call(
        "upsert_profile_account",
        {
            "id": acc["id"],
            "profile_id": prof["id"],
            "service_label": "G",
            "username_or_email": "bk@e.c",
            "secret_notes": new_note,
            "totp_secret": new_totp,
        },
    )
    assert cfm_session.call("reveal_account_secret_notes", {"account_id": acc["id"]}) == new_note

    # 3. Force explicit WAL checkpoint into main DB pages and take distinct backup #2
    db_path = isolated_data_root / "db" / "manager.db"
    assert db_path.is_file() and db_path.stat().st_size > 0
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    try:
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        conn.close()

    # Advance past 1-second filename granularity (`manager-YYYYMMDD-HHMMSS.db`)
    while int(time.time()) <= t_bk1:
        time.sleep(0.05)
    cfm_session.call("create_db_backup_now")

    # 4. Assert >= 2 rolling backups exist (pre-rotation + post-rotation) and scan ALL DB + backup bytes
    backups = cfm_session.call("list_db_backups")
    assert len(backups) >= 2, f"Expected >= 2 backups after rotation, got {backups!r}"
    backup_files = sorted((isolated_data_root / "db" / "backups").glob("manager-*.db"))
    assert len(backup_files) >= 2, f"Expected >= 2 backup files on disk, got {backup_files!r}"

    all_canaries = [orig_pw, orig_note, orig_totp, new_pw, new_note, new_totp]
    # Live DB + WAL/SHM + entire db/ tree
    assert_no_plaintext_secrets([isolated_data_root / "db"], all_canaries, require_non_empty=True)
    # Explicitly verify EVERY backup snapshot file individually is non-empty and secret-free
    for bf in backup_files:
        assert_no_plaintext_secrets([bf], all_canaries, require_non_empty=True)


def test_io_error_structured_when_target_path_readonly(cfm_session, tmp_path: Path) -> None:
    """T2-025 (F004, IoError): Exporting .onp into a non-writable target path returns structured IoError(operation, path)."""
    prof = cfm_session.call("create_profile", {"name": "RoExport"})["profile"]
    ro_dir = tmp_path / "readonly_dir"
    ro_dir.mkdir()
    os.chmod(ro_dir, 0o555)
    try:
        cfm_session.call_expect_error(
            "export_profile_archive",
            "IO_ERROR",
            {"profile_id": prof["id"], "dest_path": str(ro_dir / "out.onp"), "password": None, "opts": {"include_accounts": False}},
            expected_param_keys=("operation", "path"),
        )
    finally:
        os.chmod(ro_dir, 0o755)


def test_oss_operations_never_return_capability_not_available(cfm_session, tmp_path: Path) -> None:
    """T2-026 (F002, CapabilityNotAvailable): Full sweep of local OSS commands succeeds with persisted artifacts and never emits CapabilityNotAvailable."""
    p = cfm_session.call("create_profile", {"name": "Oss1"})["profile"]
    p2 = cfm_session.call("clone_profile", {"id": p["id"], "opts": {"new_name": "Oss2", "copy_cookies": False, "copy_proxy": False, "copy_extensions": False}})["profile"]
    grp = cfm_session.call("upsert_group", {"name": "OssG"})
    tag = cfm_session.call("upsert_tag", {"name": "OssT"})
    px = cfm_session.call("upsert_proxy", {"name": "OssP", "protocol": "http", "host": "127.0.0.1", "port": 8726})
    acc = cfm_session.call("upsert_profile_account", {"profile_id": p["id"], "service_label": "G", "username_or_email": "oss@e.c", "totp_secret": CANONICAL_B32_SECRET})
    cfm_session.call("create_db_backup_now")
    archive_path = tmp_path / "oss.onp"
    cfm_session.call("export_profile_archive", {"profile_id": p["id"], "dest_path": str(archive_path), "password": None, "opts": {"include_accounts": False}})

    for label, rec in (("profile", p), ("clone", p2), ("group", grp), ("tag", tag), ("proxy", px), ("account", acc)):
        assert isinstance(rec, dict) and isinstance(rec.get("id"), str) and rec["id"].strip(), f"Missing ID for {label}: {rec!r}"
    assert p["id"] != p2["id"]
    profiles = cfm_session.call("list_profiles", {"filter": {}})
    assert isinstance(profiles, list) and len(profiles) == 2
    assert {item["id"] for item in profiles} == {p["id"], p2["id"]}
    backups = cfm_session.call("list_db_backups")
    assert isinstance(backups, list) and len(backups) >= 1
    assert archive_path.is_file() and archive_path.stat().st_size > 6

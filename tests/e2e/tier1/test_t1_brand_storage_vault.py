"""Tier 1 Module 1.1: Brand, Open-Core, Workspace, Error Contract, DataRoot, SQLite, Backups, AEAD, Vault, TOTP, Logger.

Tests T1-001 through T1-028 (28 tests) covering F001-F012 (+ F044 sync-ready columns).
"""

from __future__ import annotations

import json
import re
import subprocess
import time
import tomllib
from pathlib import Path

import pytest

from fixtures.rfc6238_vectors import (
    CANONICAL_B32_SECRET,
    RFC6238_SEED_SHA256_B32,
    RFC6238_SEED_SHA512_B32,
    VALID_OTPAUTH_URIS,
    verify_live_totp_code,
)
from harness.cli_client import CfmCliClient
from harness.fs_sqlite import (
    EXPECTED_MANAGER_TABLES,
    assert_all_db_paths_relative,
    assert_no_plaintext_secrets,
    assert_no_plaintext_secrets_in_text,
    assert_posix_mode_0600,
    assert_vault_argon2id_params,
    build_xpi,
    inspect_manager_db,
    query_manager_db,
)
from harness.scenarios import extract_totp_entries, seed_active_kernel

pytestmark = pytest.mark.tier1


def test_brand_toml_all_ten_keys_and_bootstrap_match(repo_root: Path, cfm_cli: CfmCliClient) -> None:
    """T1-001 (F001, F036): brand.toml defines all 10 brand keys and matches get_app_bootstrap."""
    brand_path = repo_root / "brand.toml"
    assert brand_path.is_file(), f"Missing repo root brand.toml at {brand_path}"
    parsed = tomllib.loads(brand_path.read_text(encoding="utf-8"))
    brand_tbl = parsed.get("brand")
    assert isinstance(brand_tbl, dict), "brand.toml must have [brand] table"

    required_keys = (
        "app_name",
        "app_id",
        "product_slug",
        "binary_name",
        "data_dir_name",
        "archive_ext",
        "protocol_scheme",
        "upstream_kernel_repo",
        "license",
        "repository_url",
    )
    for k in required_keys:
        assert k in brand_tbl and isinstance(brand_tbl[k], str) and brand_tbl[k].strip(), (
            f"brand.toml missing non-empty key {k!r}"
        )

    boot = cfm_cli.exec("get_app_bootstrap")
    assert isinstance(boot, dict) and isinstance(boot.get("brand"), dict)
    for k in required_keys:
        assert boot["brand"].get(k) == brand_tbl[k], (
            f"Bootstrap brand.{k} mismatch: {boot['brand'].get(k)!r} != {brand_tbl[k]!r}"
        )


def test_open_core_capability_gate_no_login_no_telemetry_unlimited(cfm_session) -> None:
    """T1-002 (F002, F003): Zero login gate, telemetry disabled, 10+ local profiles without cap."""
    boot = cfm_session.call("get_app_bootstrap")
    if "telemetry_enabled" in boot:
        assert boot["telemetry_enabled"] is False
    if "capabilities" in boot and isinstance(boot["capabilities"], dict):
        assert boot["capabilities"].get("telemetry_enabled", False) is False
        assert boot["capabilities"].get("max_local_profiles") is None

    created_ids = []
    for i in range(10):
        prof = cfm_session.call("create_profile", {"name": f"OpenCore-Profile-{i}"})["profile"]
        created_ids.append(prof["id"])
    assert len(set(created_ids)) == 10


def test_workspace_eight_crates_and_open_core_structure(repo_root: Path, cfm_cli_bin: Path) -> None:
    """T1-003 (F003, F044): Root Cargo.toml lists all 8 core crates + src-tauri; cfm-cli --help exits 0."""
    cargo_path = repo_root / "Cargo.toml"
    assert cargo_path.is_file(), f"Missing workspace Cargo.toml at {cargo_path}"
    parsed = tomllib.loads(cargo_path.read_text(encoding="utf-8"))
    members = set(parsed.get("workspace", {}).get("members", []))
    expected = {
        "crates/cfm-domain",
        "crates/cfm-crypto",
        "crates/cfm-storage",
        "crates/cfm-fingerprint",
        "crates/cfm-proxy",
        "crates/cfm-kernel",
        "crates/cfm-engine",
        "crates/cfm-app",
        "apps/desktop/src-tauri",
    }
    missing = expected - members
    assert not missing, f"Workspace Cargo.toml missing members: {sorted(missing)}"

    proc = subprocess.run([str(cfm_cli_bin), "--help"], capture_output=True, text=True, timeout=10, check=False)
    assert proc.returncode == 0, f"cfm-cli --help failed: rc={proc.returncode} stderr={proc.stderr!r}"


def test_structured_error_contract_envelope_and_zero_prose(cfm_cli: CfmCliClient) -> None:
    """T1-004 (F004): Error responses strictly follow {ok:false, error:{code, params}} with exit code 1."""
    missing_id = "00000000-0000-4000-8000-000000000099"
    err = cfm_cli.exec_expect_error(
        "get_profile_detail",
        "PROFILE_NOT_FOUND",
        {"id": missing_id},
        expected_param_keys=("profile_id",),
    )
    assert err.params["profile_id"] == missing_id
    assert set(err.raw_response["error"].keys()) == {"code", "params"}


def test_data_root_portable_via_portable_flag(cfm_cli_bin: Path, portable_exe_dir: Path, isolated_xdg_home: Path) -> None:
    """T1-005 (F005): <exe_dir>/portable.flag activates Portable mode at <exe_dir>/data with full directory tree."""
    client = CfmCliClient(cfm_cli_bin, exe_dir=portable_exe_dir, xdg_data_home=isolated_xdg_home)
    boot = client.exec("get_app_bootstrap", omit_data_dir_flag=True)
    expected_root = (portable_exe_dir / "data").resolve()
    assert boot["runtime_mode"] == "portable"
    assert Path(boot["data_root"]).resolve() == expected_root
    for sub in ("db", "db/backups", "kernels", "geoip", "extensions", "profiles", "trash", "logs"):
        assert (expected_root / sub).is_dir(), f"Missing portable subdir {expected_root / sub}"


def test_data_root_portable_via_data_dir_presence(cfm_cli_bin: Path, tmp_path: Path, isolated_xdg_home: Path) -> None:
    """T1-006 (F005): <exe_dir>/data/ directory without portable.flag still activates Portable mode."""
    exe_dir = tmp_path / "exe_with_data"
    (exe_dir / "data").mkdir(parents=True)
    client = CfmCliClient(cfm_cli_bin, exe_dir=exe_dir, xdg_data_home=isolated_xdg_home)
    boot = client.exec("get_app_bootstrap", omit_data_dir_flag=True)
    assert boot["runtime_mode"] == "portable"
    assert Path(boot["data_root"]).resolve() == (exe_dir / "data").resolve()


def test_data_root_cli_flag_override(cfm_cli_bin: Path, tmp_path: Path, isolated_xdg_home: Path) -> None:
    """T1-007 (F005): --data-dir overrides data root in Installed mode."""
    exe_dir = tmp_path / "clean_exe"
    exe_dir.mkdir()
    custom_dir = tmp_path / "custom_cli_root"
    client = CfmCliClient(cfm_cli_bin, data_dir=custom_dir, exe_dir=exe_dir, xdg_data_home=isolated_xdg_home)
    boot = client.exec("get_app_bootstrap")
    assert boot["runtime_mode"] == "installed"
    assert Path(boot["data_root"]).resolve() == custom_dir.resolve()
    assert (custom_dir / "db" / "manager.db").is_file()


def test_data_root_env_var_cfm_data_dir(cfm_cli_bin: Path, tmp_path: Path, isolated_xdg_home: Path) -> None:
    """T1-008 (F005): CFM_DATA_DIR environment variable selects Installed data root when --data-dir omitted."""
    exe_dir = tmp_path / "clean_exe_env"
    exe_dir.mkdir()
    env_dir = tmp_path / "env_data_root"
    client = CfmCliClient(cfm_cli_bin, exe_dir=exe_dir, xdg_data_home=isolated_xdg_home)
    boot = client.exec("get_app_bootstrap", env={"CFM_DATA_DIR": str(env_dir)}, omit_data_dir_flag=True)
    assert boot["runtime_mode"] == "installed"
    assert Path(boot["data_root"]).resolve() == env_dir.resolve()
    assert (env_dir / "db" / "manager.db").is_file()


def test_data_root_installed_xdg_default(cfm_cli_bin: Path, tmp_path: Path) -> None:
    """T1-009 (F005): Installed default resolves to $XDG_DATA_HOME/Onigiri on Linux."""
    exe_dir = tmp_path / "clean_exe_xdg"
    exe_dir.mkdir()
    xdg_home = tmp_path / "custom_xdg"
    xdg_home.mkdir()
    client = CfmCliClient(cfm_cli_bin, exe_dir=exe_dir, xdg_data_home=xdg_home)
    boot = client.exec("get_app_bootstrap", omit_data_dir_flag=True)
    assert boot["runtime_mode"] == "installed"
    assert Path(boot["data_root"]).resolve() == (xdg_home / "Onigiri").resolve()


def test_portable_mode_persists_relative_paths_only(
    cfm_cli_bin: Path, portable_exe_dir: Path, isolated_xdg_home: Path, tmp_path: Path
) -> None:
    """T1-010 (F005, F019, F033): Portable DB stores strictly relative POSIX paths for kernels and extensions."""
    client = CfmCliClient(cfm_cli_bin, exe_dir=portable_exe_dir, xdg_data_home=isolated_xdg_home)
    with client.session(omit_data_dir_flag=True) as sess:
        seed_active_kernel(sess, tmp_path, version="159.0-beta.43")
        xpi = build_xpi(tmp_path / "ext.xpi")
        sess.call("import_extension_xpi", {"xpi_path": str(xpi)})

    db_path = portable_exe_dir / "data" / "db" / "manager.db"
    assert_all_db_paths_relative(db_path, forbidden_prefixes=(str(portable_exe_dir),))


def test_sqlite_pragmas_wal_full_fk_and_migrations_table(cfm_cli: CfmCliClient, isolated_data_root: Path) -> None:
    """T1-011 (F006): manager.db runs in WAL mode, passes integrity/FK checks, and records migration v1."""
    cfm_cli.exec("get_app_bootstrap")
    snap = inspect_manager_db(isolated_data_root / "db" / "manager.db")
    assert snap.journal_mode == "wal"
    assert snap.integrity_check == "ok"
    assert snap.foreign_key_violations == []
    assert snap.has_schema_migrations is True
    assert 1 in snap.applied_migrations


def test_sqlite_all_twelve_tables_and_sync_columns(cfm_cli: CfmCliClient, isolated_data_root: Path) -> None:
    """T1-012 (F006, F044): All 12 domain tables exist with sync-ready columns and indexes."""
    cfm_cli.exec("get_app_bootstrap")
    snap = inspect_manager_db(isolated_data_root / "db" / "manager.db")
    missing = EXPECTED_MANAGER_TABLES - snap.tables
    assert not missing, f"Missing SQLite tables: {sorted(missing)}"

    for tbl in ("groups", "tags", "proxies", "profiles", "extensions"):
        cols = set(snap.columns_by_table[tbl])
        for req_col in ("id", "revision", "created_at", "updated_at", "deleted_at"):
            assert req_col in cols, f"Table {tbl} missing sync column {req_col!r}: {cols}"
    for tbl in ("profile_accounts",):
        cols = set(snap.columns_by_table[tbl])
        for req_col in ("id", "revision", "created_at", "updated_at"):
            assert req_col in cols, f"Table {tbl} missing sync column {req_col!r}"
    assert "revision" in snap.columns_by_table["profile_fingerprints"]
    assert "updated_at" in snap.columns_by_table["profile_fingerprints"]


def test_sqlite_foreign_key_enforcement_and_check_constraints(cfm_cli: CfmCliClient, isolated_data_root: Path) -> None:
    """T1-013 (F006): Foreign key ON DELETE SET NULL/CASCADE and CHECK constraints enforced."""
    cfm_cli.exec("get_app_bootstrap")
    db_path = isolated_data_root / "db" / "manager.db"
    snap = inspect_manager_db(db_path)

    prof_fks = {fk["from"]: fk["on_delete"].upper() for fk in snap.foreign_keys_by_table["profiles"]}
    assert prof_fks.get("group_id") == "SET NULL"
    assert prof_fks.get("proxy_id") == "SET NULL"

    for child_tbl in ("profile_fingerprints", "profile_accounts", "profile_tags", "profile_extensions", "profile_leases"):
        on_deletes = {fk["on_delete"].upper() for fk in snap.foreign_keys_by_table[child_tbl]}
        assert "CASCADE" in on_deletes, f"Table {child_tbl} missing ON DELETE CASCADE: {snap.foreign_keys_by_table[child_tbl]}"

    ddl_rows = query_manager_db(db_path, "SELECT name, sql FROM sqlite_master WHERE type='table'")
    ddl_map = {r[0]: (r[1] or "") for r in ddl_rows}
    assert "CHECK" in ddl_map["proxies"].upper()
    assert "CHECK" in ddl_map["profile_fingerprints"].upper()


def test_rolling_online_backup_manual_creation_and_integrity(cfm_session, isolated_data_root: Path) -> None:
    """T1-014 (F007): create_db_backup_now creates a valid integrity-checked SQLite backup containing seeded rows."""
    prof = cfm_session.call("create_profile", {"name": "BackupSeedProfile"})["profile"]
    cfm_session.call("upsert_proxy", {"name": "BackupProxy", "protocol": "http", "host": "127.0.0.1", "port": 8080})
    created = cfm_session.call("create_db_backup_now")
    backups = cfm_session.call("list_db_backups")
    assert len(backups) >= 1

    backup_dir = isolated_data_root / "db" / "backups"
    files = sorted(backup_dir.glob("manager-*.db"))
    assert files, f"No manager-*.db backup files created under {backup_dir} (resp={created!r})"
    assert any(re.match(r"^manager-\d{8}-\d{6}.*\.db$", f.name) for f in files)

    newest = files[-1]
    snap = inspect_manager_db(newest)
    assert snap.integrity_check == "ok"
    rows = query_manager_db(newest, "SELECT id, name FROM profiles WHERE id = ?", (prof["id"],))
    assert rows == [(prof["id"], "BackupSeedProfile")]


def test_rolling_online_backup_retention_keeps_seven(cfm_session, isolated_data_root: Path) -> None:
    """T1-015 (F007): Rolling backups prune oldest excess and keep strictly 7 newest backups."""
    backup_dir = isolated_data_root / "db" / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    for i in range(1, 10):
        (backup_dir / f"manager-20260101-0000{i:02d}.db").write_bytes(b"seed-backup")

    cfm_session.call("create_db_backup_now")
    backups = cfm_session.call("list_db_backups")
    files = sorted(backup_dir.glob("manager-*.db"))
    names = [f.name for f in files]
    assert len(files) == 7, f"Expected strictly 7 retained backups after pruning, got {names!r}"
    assert len(backups) == 7
    for old_i in range(1, 4):
        assert f"manager-20260101-0000{old_i:02d}.db" not in names, (
            f"Oldest backup manager-20260101-0000{old_i:02d}.db was not pruned: {names!r}"
        )
    assert inspect_manager_db(files[-1]).integrity_check == "ok"


def test_aead_xchacha20poly1305_wire_format_and_unique_nonces(cfm_session, isolated_data_root: Path) -> None:
    """T1-016 (F008): Identical passwords encrypt with XChaCha20-Poly1305 (0x01 || 24B nonce || ct+16B tag) and unique nonces."""
    pw = "Sup3rS3cretP@ss!"
    p1 = cfm_session.call("upsert_proxy", {"name": "P1", "protocol": "http", "host": "127.0.0.1", "port": 8001, "username": "u", "password": pw})
    p2 = cfm_session.call("upsert_proxy", {"name": "P2", "protocol": "http", "host": "127.0.0.1", "port": 8002, "username": "u", "password": pw})

    db_path = isolated_data_root / "db" / "manager.db"
    rows = query_manager_db(
        db_path,
        "SELECT id, password_enc FROM proxies WHERE id IN (?, ?) ORDER BY port",
        (p1["id"], p2["id"]),
    )
    assert len(rows) == 2
    b1, b2 = bytes(rows[0][1]), bytes(rows[1][1])
    expected_len = 1 + 24 + len(pw.encode("utf-8")) + 16
    assert len(b1) == expected_len and len(b2) == expected_len
    assert b1[0] == 0x01 and b2[0] == 0x01
    assert b1[1:25] != b2[1:25], "Two encryptions of same plaintext MUST use distinct 192-bit nonces"
    assert b1 != b2


def test_zero_plaintext_secrets_in_manager_db_bytes(cfm_session, isolated_data_root: Path) -> None:
    """T1-017 (F008, F016, F020): Raw scan of manager.db/wal/shm finds zero plaintext passwords, notes, or TOTP secrets."""
    pw_canary = "CANARY_PROXY_PW_T1017_XYZ"
    note_canary = "CANARY_NOTE_RECOVERY_CODES_987654"
    totp_canary = "JBSWY3DPEHPK3PXP"

    cfm_session.call("upsert_proxy", {"name": "SecProxy", "protocol": "http", "host": "127.0.0.1", "port": 8111, "username": "u", "password": pw_canary})
    prof = cfm_session.call("create_profile", {"name": "SecProfile"})["profile"]
    cfm_session.call(
        "upsert_profile_account",
        {
            "profile_id": prof["id"],
            "service_label": "Google",
            "username_or_email": "sec@example.com",
            "secret_notes": note_canary,
            "totp_secret": totp_canary,
            "totp_digits": 6,
            "totp_period": 30,
            "totp_algorithm": "SHA1",
        },
    )
    # Trigger checkpoint via online backup
    cfm_session.call("create_db_backup_now")
    assert (isolated_data_root / "db" / "manager.db").is_file()
    assert_no_plaintext_secrets([isolated_data_root / "db"], [pw_canary, note_canary, totp_canary])


def test_vault_mode_a_seamless_portable_key_and_unprotected_flag(
    cfm_cli_bin: Path, portable_exe_dir: Path, isolated_xdg_home: Path
) -> None:
    """T1-018 (F009): Portable Mode A Seamless creates 32-byte vault.key, vault.meta.json, and sets portable_unprotected=true."""
    client = CfmCliClient(cfm_cli_bin, exe_dir=portable_exe_dir, xdg_data_home=isolated_xdg_home)
    vs = client.exec("get_vault_status", omit_data_dir_flag=True)
    assert vs["mode"] == "seamless"
    assert vs["unlocked"] is True
    assert vs["portable_unprotected"] is True

    data_root = portable_exe_dir / "data"
    vkey = data_root / "vault.key"
    vmeta = data_root / "vault.meta.json"
    assert vkey.is_file() and len(vkey.read_bytes()) == 32
    assert vmeta.is_file()


def test_vault_mode_a_installed_headless_file_permissions_0600(
    cfm_cli: CfmCliClient, isolated_data_root: Path
) -> None:
    """T1-019 (F009): Headless Linux Installed Mode A falls back cleanly to 0o600 vault.key and records file_fallback."""
    vs = cfm_cli.exec("get_vault_status")
    assert vs["mode"] == "seamless"
    assert vs["unlocked"] is True

    vkey = isolated_data_root / "vault.key"
    assert_posix_mode_0600(vkey)
    meta = json.loads((isolated_data_root / "vault.meta.json").read_text(encoding="utf-8"))
    assert meta.get("key_storage") == "file_fallback"


def test_vault_mode_b_enable_master_password_and_argon2id_meta(
    cfm_cli_bin: Path, portable_exe_dir: Path, isolated_xdg_home: Path
) -> None:
    """T1-020 (F010): Enabling Master Password writes Argon2id (65536, 3, 4) metadata and deletes plaintext vault.key."""
    client = CfmCliClient(cfm_cli_bin, exe_dir=portable_exe_dir, xdg_data_home=isolated_xdg_home)
    data_root = portable_exe_dir / "data"
    with client.session(omit_data_dir_flag=True) as sess:
        assert sess.call("get_vault_status")["portable_unprotected"] is True
        vs = sess.call("enable_master_password", {"password": "Correct-Horse-99!"})
        assert vs["mode"] == "master_password"
        assert vs["unlocked"] is True
        assert vs["portable_unprotected"] is False

    assert not (data_root / "vault.key").exists(), "Plaintext vault.key must be removed when Master Password enabled"
    assert_vault_argon2id_params(data_root / "vault.meta.json", 65536, 3, 4)


def test_vault_mode_b_lock_and_unlock_persists_across_restart(cfm_cli: CfmCliClient) -> None:
    """T1-021 (F010): Locking emits vault-status-changed, fresh process starts locked, and unlock restores decryption."""
    secret_note = "TopSecret-Recovery-2026"
    with cfm_cli.session() as sess:
        prof = sess.call("create_profile", {"name": "VaultRestart"})["profile"]
        acc = sess.call(
            "upsert_profile_account",
            {
                "profile_id": prof["id"],
                "service_label": "Google",
                "username_or_email": "v@example.com",
                "secret_notes": secret_note,
            },
        )
        sess.call("enable_master_password", {"password": "Master-Lock-99!"})
        sess.poll_events()
        sess.call("lock_vault")
        ev_lock = sess.wait_for_event("onigiri://vault-status-changed", lambda p: p.get("unlocked") is False, timeout=5.0)
        assert ev_lock["payload"]["unlocked"] is False

    # Restart completely new process -> must start locked
    with cfm_cli.session() as sess2:
        vs = sess2.call("get_vault_status")
        assert vs["mode"] == "master_password"
        assert vs["unlocked"] is False
        sess2.call("unlock_vault", {"password": "Master-Lock-99!"})
        ev_unlock = sess2.wait_for_event("onigiri://vault-status-changed", lambda p: p.get("unlocked") is True, timeout=5.0)
        assert ev_unlock["payload"]["unlocked"] is True
        revealed = sess2.call("reveal_account_secret_notes", {"account_id": acc["id"]})
        assert revealed == secret_note


def test_vault_mode_b_change_master_password_instant_rewrap(cfm_cli: CfmCliClient, isolated_data_root: Path) -> None:
    """T1-022 (F010): Changing Master Password re-wraps DEK only; raw DB ciphertext BLOBs and revisions stay unchanged."""
    db_path = isolated_data_root / "db" / "manager.db"
    with cfm_cli.session() as sess:
        px = sess.call("upsert_proxy", {"name": "RewrapP", "protocol": "http", "host": "127.0.0.1", "port": 8222, "username": "u", "password": "pw1"})
        prof = sess.call("create_profile", {"name": "RewrapProf"})["profile"]
        acc = sess.call(
            "upsert_profile_account",
            {"profile_id": prof["id"], "service_label": "Google", "username_or_email": "rw@ex.com", "secret_notes": "note-rewrap"},
        )
        sess.call("enable_master_password", {"password": "OldPassword#123"})

        px_before = query_manager_db(db_path, "SELECT hex(password_enc), revision FROM proxies WHERE id = ?", (px["id"],))
        acc_before = query_manager_db(db_path, "SELECT hex(secret_notes_enc), revision FROM profile_accounts WHERE id = ?", (acc["id"],))

        sess.call("change_master_password", {"current": "OldPassword#123", "next": "NewPassword#456"})

        px_after = query_manager_db(db_path, "SELECT hex(password_enc), revision FROM proxies WHERE id = ?", (px["id"],))
        acc_after = query_manager_db(db_path, "SELECT hex(secret_notes_enc), revision FROM profile_accounts WHERE id = ?", (acc["id"],))
        assert px_before == px_after, "Proxy ciphertext BLOB/revision must NOT change on master password change"
        assert acc_before == acc_after, "Account ciphertext BLOB/revision must NOT change on master password change"

        sess.call("lock_vault")
        sess.call("unlock_vault", {"password": "NewPassword#456"})
        assert sess.call("reveal_account_secret_notes", {"account_id": acc["id"]}) == "note-rewrap"


def test_vault_mode_b_disable_master_password_returns_to_seamless(cfm_cli: CfmCliClient) -> None:
    """T1-023 (F010): Disabling Master Password restores Seamless auto-unlock across restarts."""
    with cfm_cli.session() as sess:
        prof = sess.call("create_profile", {"name": "DisableMP"})["profile"]
        acc = sess.call(
            "upsert_profile_account",
            {"profile_id": prof["id"], "service_label": "Ads", "username_or_email": "d@ex.com", "secret_notes": "keep-me"},
        )
        sess.call("enable_master_password", {"password": "TempMaster#99"})
        vs = sess.call("disable_master_password", {"current": "TempMaster#99"})
        assert vs["mode"] == "seamless"
        assert vs["unlocked"] is True

    with cfm_cli.session() as sess2:
        vs2 = sess2.call("get_vault_status")
        assert vs2["mode"] == "seamless" and vs2["unlocked"] is True
        assert sess2.call("reveal_account_secret_notes", {"account_id": acc["id"]}) == "keep-me"


def test_vault_idle_lock_minutes_config_and_timeout_event(cfm_session) -> None:
    """T1-024 (F010): set_idle_lock_minutes persists integer timeout and null clearing in vault status & settings."""
    cfm_session.call("enable_master_password", {"password": "IdleLock#2026"})
    vs1 = cfm_session.call("set_idle_lock_minutes", {"minutes": 1})
    assert vs1["idle_lock_minutes"] == 1
    assert cfm_session.call("get_vault_status")["idle_lock_minutes"] == 1
    assert cfm_session.call("get_settings")["idle_lock_minutes"] == 1

    vs2 = cfm_session.call("set_idle_lock_minutes", {"minutes": None})
    assert vs2["idle_lock_minutes"] is None
    assert cfm_session.call("get_vault_status")["idle_lock_minutes"] is None


def test_totp_parse_otpauth_uri_sha1_sha256_sha512(cfm_session) -> None:
    """T1-025 (F011): parse_otpauth_uri parses SHA1/6/30, SHA256/8/60, and SHA512/6/30 URIs accurately."""
    for vec in VALID_OTPAUTH_URIS:
        parsed = cfm_session.call("parse_otpauth_uri", {"uri": vec["uri"]})
        assert parsed["secret_base32"].upper().rstrip("=") == vec["secret"].upper().rstrip("=")
        assert parsed["issuer"] == vec["issuer"]
        assert parsed["account_name"] == vec["account_name"]
        assert parsed["digits"] == vec["digits"]
        assert parsed["period"] == vec["period"]
        assert str(parsed["algorithm"]).upper() == vec["algorithm"]


def test_totp_live_code_generation_matches_rfc6238_reference(cfm_session) -> None:
    """T1-026 (F011, F016): Live TOTP generation for SHA1/6/30, SHA256/8/60, and SHA512/6/30 matches RFC 6238 reference."""
    specs = [
        ("TotpSHA1", "SvcSHA1", CANONICAL_B32_SECRET, 6, 30, "SHA1"),
        ("TotpSHA256", "SvcSHA256", RFC6238_SEED_SHA256_B32, 8, 60, "SHA256"),
        ("TotpSHA512", "SvcSHA512", RFC6238_SEED_SHA512_B32, 6, 30, "SHA512"),
    ]
    for prof_name, label, sec, digits, period, algo in specs:
        prof = cfm_session.call("create_profile", {"name": prof_name})["profile"]
        cfm_session.call(
            "upsert_profile_account",
            {
                "profile_id": prof["id"],
                "service_label": label,
                "username_or_email": f"{label.lower()}@ex.com",
                "totp_secret": sec,
                "totp_digits": digits,
                "totp_period": period,
                "totp_algorithm": algo,
            },
        )
        now = int(time.time())
        codes_resp = cfm_session.call("get_profile_totp_codes", {"profile_ids": [prof["id"]]})
        entries = extract_totp_entries(codes_resp, prof["id"])
        assert len(entries) == 1, f"Expected 1 TOTP entry for {algo} profile {prof['id']}, got {codes_resp!r}"
        entry = entries[0]
        code = str(entry["code"])
        rem = int(entry["remaining_seconds"])
        per = int(entry["period"])
        assert per == period, f"Expected period={period} for {algo}, got {per}"
        assert 1 <= rem <= period
        assert len(code) == digits and code.isdigit(), f"Expected {digits}-digit code for {algo}, got {code!r}"
        assert verify_live_totp_code(code, sec, rem, period=period, digits=digits, algorithm=algo, now=now), (
            f"RFC 6238 mismatch for {algo}/{digits}/{period}: code={code!r} rem={rem} now={now}"
        )


def test_rolling_logger_creates_daily_log_file(cfm_cli: CfmCliClient, isolated_data_root: Path) -> None:
    """T1-027 (F012): Running CLI commands writes a non-empty daily rolling log file under <DATA_ROOT>/logs/."""
    cfm_cli.exec("get_app_bootstrap")
    cfm_cli.exec("create_profile", {"name": "LogCheck"})
    log_dir = isolated_data_root / "logs"
    assert log_dir.is_dir()
    log_files = [p for p in log_dir.iterdir() if p.is_file() and p.stat().st_size > 0]
    assert log_files, f"Expected at least one non-empty rolling log file under {log_dir}"


def test_rolling_logger_redacts_secrets_in_normal_operations(cfm_cli: CfmCliClient, isolated_data_root: Path) -> None:
    """T1-028 (F012): Normal operations with secrets leave zero raw secret canaries in <DATA_ROOT>/logs/."""
    pw_c = "LOG_CANARY_PROXY_PW_028"
    note_c = "LOG_CANARY_NOTE_028"
    totp_c = "MFRGGZDFMZTWQ2LK"
    cookie_c = "LOG_CANARY_COOKIE_VAL_028"

    with cfm_cli.session(env={"RUST_LOG": "info"}) as sess:
        sess.call("upsert_proxy", {"name": "LogPx", "protocol": "http", "host": "127.0.0.1", "port": 8333, "username": "u", "password": pw_c})
        prof = sess.call("create_profile", {"name": "LogProf"})["profile"]
        acc = sess.call(
            "upsert_profile_account",
            {
                "profile_id": prof["id"],
                "service_label": "Google",
                "username_or_email": "log@ex.com",
                "secret_notes": note_c,
                "totp_secret": totp_c,
            },
        )
        assert sess.call("reveal_account_secret_notes", {"account_id": acc["id"]}) == note_c
        sess.call(
            "import_profile_cookies",
            {
                "profile_id": prof["id"],
                "format": "json",
                "mode": "merge",
                "content": json.dumps([{"name": "SID", "value": cookie_c, "domain": ".google.com", "path": "/", "expirationDate": int(time.time()) + 3600}]),
            },
        )

    canaries = [pw_c, note_c, totp_c, cookie_c]
    assert_no_plaintext_secrets([isolated_data_root / "logs"], canaries)
    assert_no_plaintext_secrets_in_text(sess.recent_stderr, canaries, context="T1-028 cfm-cli stderr")

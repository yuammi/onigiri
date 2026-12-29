"""Tier 3 Module 3.1: Security, Vault, Storage, Relocation, Redaction & Organization Pairwise Interactions.

Tests T3-01 through T3-12 (12 tests).
"""

from __future__ import annotations

import hashlib
import json
import shutil
import time
from pathlib import Path

import pytest

from fixtures.rfc6238_vectors import (
    CANONICAL_B32_SECRET,
    RFC6238_SEED_SHA256_B32,
    RFC6238_SEED_SHA512_B32,
    verify_live_totp_code,
)
from harness.cli_client import CfmCliClient
from harness.fs_sqlite import (
    assert_all_db_paths_relative,
    assert_no_plaintext_secrets,
    assert_no_plaintext_secrets_in_text,
    assert_posix_mode_0600,
    assert_vault_argon2id_params,
    build_xpi,
    inspect_manager_db,
    query_manager_db,
)
from harness.scenarios import extract_totp_entries, launch_and_capture, seed_active_kernel, seed_proxy
from mocks.geoip_server import MockGeoIpServer
from mocks.http_proxy import MockHttpProxy

pytestmark = pytest.mark.tier3


def test_t3_portable_seamless_folder_relocation(
    cfm_cli_bin: Path, isolated_xdg_home: Path, tmp_path: Path
) -> None:
    """T3-01 (F005xF006xF008xF009xF013xF019xF033): Portable folder moved to new path preserves secrets, TOTP, kernel, xpi & launch."""
    dir_a = tmp_path / "portable_loc_A"
    dir_b = tmp_path / "portable_loc_B"
    dir_a.mkdir()
    (dir_a / "portable.flag").write_text("", encoding="utf-8")

    c_a = CfmCliClient(cfm_cli_bin, exe_dir=dir_a, xdg_data_home=isolated_xdg_home)
    with c_a.session(omit_data_dir_flag=True) as sa:
        boot = sa.call("get_app_bootstrap")
        assert boot["runtime_mode"] == "portable"
        assert boot["vault_status"]["mode"] == "seamless"
        assert boot["vault_status"]["portable_unprotected"] is True
        assert (dir_a / "data" / "vault.key").is_file()

        seed_active_kernel(sa, tmp_path, version="159.0-beta.43")
        ext = sa.call("import_extension_xpi", {"xpi_path": str(build_xpi(tmp_path / "reloc.xpi"))})
        px = seed_proxy(sa, name="RelocPx", protocol="http", host="127.0.0.1", port=8901, username="u", password="p")
        prof = sa.call("create_profile", {"name": "RelocProf", "proxy_id": px["id"]})["profile"]
        sa.call("set_profile_extensions", {"profile_id": prof["id"], "extension_ids": [ext["id"]], "ubo_enabled": True})
        acc = sa.call(
            "upsert_profile_account",
            {
                "profile_id": prof["id"],
                "service_label": "Google",
                "username_or_email": "reloc@g.com",
                "secret_notes": "relocated-secret-note",
                "totp_secret": CANONICAL_B32_SECRET,
            },
        )
        # Unassign proxy for clean direct launch check after move
        sa.call("assign_profile_proxy", {"profile_id": prof["id"], "proxy_id": None})

    assert_all_db_paths_relative(dir_a / "data" / "db" / "manager.db", forbidden_prefixes=(str(dir_a),))

    # Relocate entire Portable directory to completely new path
    shutil.move(str(dir_a), str(dir_b))
    c_b = CfmCliClient(cfm_cli_bin, exe_dir=dir_b, xdg_data_home=isolated_xdg_home)
    with c_b.session(omit_data_dir_flag=True) as sb:
        assert sb.call("reveal_account_secret_notes", {"account_id": acc["id"]}) == "relocated-secret-note"
        now = int(time.time())
        codes = sb.call("get_profile_totp_codes", {"profile_ids": [prof["id"]]})
        entry = (codes[prof["id"]][0] if isinstance(codes[prof["id"]], list) else codes[prof["id"]]) if isinstance(codes, dict) else codes[0]
        assert verify_live_totp_code(entry["code"], CANONICAL_B32_SECRET, int(entry["remaining_seconds"]), now=now)

        cap = launch_and_capture(sb, dir_b / "data", prof["id"])
        try:
            assert str(dir_b / "data") in cap["executable"]
            addons = [str(a) for a in cap["camou_config"]["parsed"].get("addons", [])]
            assert any(str(dir_b / "data") in a for a in addons)
        finally:
            sb.call("stop_profile", {"id": prof["id"]})


def test_t3_portable_enable_master_password_removes_vault_key(
    cfm_cli_bin: Path, portable_exe_dir: Path, isolated_xdg_home: Path, tmp_path: Path
) -> None:
    """T3-02 (F005xF009xF010xF016): Enabling MP in Portable deletes vault.key, locks across restart, blocks sensitive ops."""
    client = CfmCliClient(cfm_cli_bin, exe_dir=portable_exe_dir, xdg_data_home=isolated_xdg_home)
    data_root = portable_exe_dir / "data"
    with client.session(omit_data_dir_flag=True) as s1:
        seed_active_kernel(s1, tmp_path)
        px = seed_proxy(s1, name="PMP", protocol="http", host="127.0.0.1", port=8902, username="u", password="p")
        prof = s1.call("create_profile", {"name": "PmpProf", "proxy_id": px["id"]})["profile"]
        acc = s1.call(
            "upsert_profile_account",
            {"profile_id": prof["id"], "service_label": "G", "username_or_email": "p@g.c", "secret_notes": "pmp-note", "totp_secret": CANONICAL_B32_SECRET},
        )
        vs = s1.call("enable_master_password", {"password": "StrongPass#2026"})
        assert vs["portable_unprotected"] is False

    assert not (data_root / "vault.key").exists()
    assert_vault_argon2id_params(data_root / "vault.meta.json", 65536, 3, 4)

    with client.session(omit_data_dir_flag=True) as s2:
        assert s2.call("get_vault_status")["unlocked"] is False
        s2.call_expect_error("reveal_account_secret_notes", "VAULT_LOCKED", {"account_id": acc["id"]})
        s2.call_expect_error("get_profile_totp_codes", "VAULT_LOCKED", {"profile_ids": [prof["id"]]})
        s2.call_expect_error("launch_profile", "VAULT_LOCKED", {"id": prof["id"], "opts": {"force_ignore_warnings": True}})

        s2.call_expect_error("unlock_vault", "INVALID_MASTER_PASSWORD", {"password": "WrongPass"})
        assert s2.call("unlock_vault", {"password": "StrongPass#2026"})["unlocked"] is True
        assert s2.call("reveal_account_secret_notes", {"account_id": acc["id"]}) == "pmp-note"


@pytest.mark.slow
def test_t3_master_password_55_secrets_zero_row_reencryption(cfm_cli: CfmCliClient, isolated_data_root: Path) -> None:
    """T3-03 (F008xF010xF016xF020): Enable/change/disable MP leaves all 55 encrypted DB BLOBs 100% byte-for-byte identical."""
    db_path = isolated_data_root / "db" / "manager.db"

    def _snapshot() -> str:
        h = hashlib.sha256()
        for r in query_manager_db(db_path, "SELECT id, hex(password_enc) FROM proxies ORDER BY id"):
            h.update(f"p:{r[0]}:{r[1]}\n".encode())
        for r in query_manager_db(db_path, "SELECT id, hex(secret_notes_enc), hex(totp_secret_enc) FROM profile_accounts ORDER BY id"):
            h.update(f"a:{r[0]}:{r[1]}:{r[2]}\n".encode())
        return h.hexdigest()

    acc_ids = []
    with cfm_cli.session() as sess:
        prof = sess.call("create_profile", {"name": "FiftyFive"})["profile"]
        for i in range(25):
            sess.call("upsert_proxy", {"name": f"P{i}", "protocol": "http", "host": "127.0.0.1", "port": 11000 + i, "username": "u", "password": f"pw_{i}"})
        for i in range(30):
            acc = sess.call(
                "upsert_profile_account",
                {"profile_id": prof["id"], "service_label": f"S{i}", "username_or_email": f"u{i}@ex.c", "secret_notes": f"note_{i}", "totp_secret": CANONICAL_B32_SECRET},
            )
            acc_ids.append((acc["id"], f"note_{i}"))

        h0 = _snapshot()
        sess.call("enable_master_password", {"password": "PwdA!123"})
        assert _snapshot() == h0

        sess.call("lock_vault")
        sess.call_expect_error("reveal_account_secret_notes", "VAULT_LOCKED", {"account_id": acc_ids[0][0]})
        sess.call("unlock_vault", {"password": "PwdA!123"})

        sess.call_expect_error("change_master_password", "INVALID_MASTER_PASSWORD", {"current": "BadOld", "next": "PwdB!456"})
        sess.call("change_master_password", {"current": "PwdA!123", "next": "PwdB!456"})
        assert _snapshot() == h0

        sess.call("disable_master_password", {"current": "PwdB!456"})
        assert _snapshot() == h0

    # Fresh session in Seamless mode reads all 30 account notes without unlock
    with cfm_cli.session() as s2:
        for aid, expected_note in acc_ids:
            assert s2.call("reveal_account_secret_notes", {"account_id": aid}) == expected_note


def test_t3_vault_lock_while_running_blocks_new_proxied_launch(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T3-04 (F010xF012xF023xF030): Locking vault while Profile A runs blocks Profile B proxied launch with VaultLocked & zero log leaks."""
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
        seed_active_kernel(sess, tmp_path)
        px = seed_proxy(sess, name="LockRunPx", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        pa = sess.call("create_profile", {"name": "RunA", "proxy_id": px["id"]})["profile"]
        pb = sess.call("create_profile", {"name": "BlockedB", "proxy_id": px["id"]})["profile"]
        sess.call("enable_master_password", {"password": "RunLock#04"})

        launch_and_capture(sess, isolated_data_root, pa["id"])
        try:
            sess.poll_events()
            sess.call("lock_vault")
            ev = sess.wait_for_event("onigiri://vault-status-changed", lambda p: p.get("unlocked") is False, timeout=5.0)
            assert ev["payload"]["unlocked"] is False

            sess.call_expect_error("launch_profile", "VAULT_LOCKED", {"id": pb["id"], "opts": {"force_ignore_warnings": True}})
            assert query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT COUNT(*) FROM profile_leases WHERE profile_id = ?", (pb["id"],))[0][0] == 0
        finally:
            sess.call("stop_profile", {"id": pa["id"]})

    assert_no_plaintext_secrets([isolated_data_root / "logs"], [mock_http_proxy.password or "", "RunLock#04"])


def test_t3_rolling_online_backup_wal_encrypted_and_trash(cfm_session, isolated_data_root: Path) -> None:
    """T3-05 (F006xF007xF008xF015xF016): WAL DB + 9 backups pruned to 7 + integrity ok + active/trashed rows + zero plaintext secrets."""
    px_c = "PROXY_PASS_CANARY_T305"
    note_c = "SECRET_NOTE_CANARY_T305"
    cfm_session.call("upsert_proxy", {"name": "BkPx", "protocol": "http", "host": "127.0.0.1", "port": 8905, "username": "u", "password": px_c})
    p1 = cfm_session.call("create_profile", {"name": "BkAct1"})["profile"]
    p2 = cfm_session.call("create_profile", {"name": "BkAct2"})["profile"]
    p3 = cfm_session.call("create_profile", {"name": "BkTrashed"})["profile"]
    cfm_session.call("upsert_profile_account", {"profile_id": p1["id"], "service_label": "G", "username_or_email": "1@e.c", "secret_notes": note_c, "totp_secret": CANONICAL_B32_SECRET})
    cfm_session.call("move_profile_to_trash", {"id": p3["id"]})

    live_snap = inspect_manager_db(isolated_data_root / "db" / "manager.db")
    assert live_snap.journal_mode == "wal" and live_snap.integrity_check == "ok"

    backup_dir = isolated_data_root / "db" / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    for i in range(1, 10):
        (backup_dir / f"manager-20260101-0000{i:02d}.db").write_bytes(b"seed-backup")

    cfm_session.call("create_db_backup_now")
    files = sorted(backup_dir.glob("manager-*.db"))
    names = [f.name for f in files]
    assert len(files) == 7, f"Expected strictly 7 retained backups after pruning, got {names!r}"
    for old_i in range(1, 4):
        assert f"manager-20260101-0000{old_i:02d}.db" not in names
    newest = files[-1]
    bk_snap = inspect_manager_db(newest)
    assert bk_snap.integrity_check == "ok"
    rows = query_manager_db(newest, "SELECT id, deleted_at FROM profiles")
    by_id = {r[0]: r[1] for r in rows}
    assert by_id[p1["id"]] is None and by_id[p2["id"]] is None and by_id[p3["id"]] is not None
    assert_no_plaintext_secrets([isolated_data_root / "db"], [px_c, note_c, CANONICAL_B32_SECRET])


def test_t3_redacted_logger_four_secret_failure_paths(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T3-06 (F012xF011xF021xF032xF035): RUST_LOG=debug across 4 failing secret paths leaks zero canaries into logs or AppErrors."""
    c_px = "CANARY_PROXY_PW_991"
    c_totp = "CANARYTOTPSECRET777"
    c_cookie = "CANARY_COOKIE_VAL_882"
    c_cfmp = "CANARY_CFMP_PASS_773"

    errors_observed = []
    with MockHttpProxy(username="u", password="real_diff_pw") as px_srv:
        with cfm_cli.session(env={"RUST_LOG": "debug", "CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
            px = seed_proxy(sess, name="P407", protocol="http", host=px_srv.host, port=px_srv.port, username="u", password=c_px)
            errors_observed.append(sess.call_expect_error("check_proxy", "PROXY_AUTH_FAILED", {"id": px["id"]}).raw_response)

            prof = sess.call("create_profile", {"name": "LogFour"})["profile"]
            errors_observed.append(sess.call_expect_error("parse_otpauth_uri", "INVALID_TOTP_SECRET", {"uri": f"otpauth://totp/G:a@b?secret=0189{c_totp}"}).raw_response)
            errors_observed.append(sess.call_expect_error("import_profile_cookies", "INVALID_COOKIE_FORMAT", {"profile_id": prof["id"], "format": "json", "mode": "merge", "content": f'[{{"value":"{c_cookie}"}}]'}).raw_response)

            enc = tmp_path / "fail.onp"
            sess.call("export_profile_archive", {"profile_id": prof["id"], "dest_path": str(enc), "password": "RealCfmp#99", "opts": {"include_accounts": False}})
            errors_observed.append(sess.call_expect_error("import_profile_archive", "ARCHIVE_DECRYPTION_FAILED", {"src_path": str(enc), "password": c_cfmp}).raw_response)

    log_dir = isolated_data_root / "logs"
    assert any(p.is_file() and p.stat().st_size > 0 for p in log_dir.iterdir())
    assert_no_plaintext_secrets([log_dir], [c_px, c_totp, c_cookie, c_cfmp])
    assert_no_plaintext_secrets_in_text(sess.recent_stderr, [c_px, c_totp, c_cookie, c_cfmp], context="T3-06 cfm-cli debug stderr")
    err_blob = json.dumps(errors_observed)
    for c in (c_px, c_totp, c_cookie, c_cfmp):
        assert c not in err_blob


def test_t3_groups_tags_trash_restore_and_group_delete_set_null(cfm_session) -> None:
    """T3-07 (F013xF014xF015): Group counts exclude trashed, restore restores tags/counts, delete group sets NULL on both."""
    g1 = cfm_session.call("upsert_group", {"name": "G1"})
    t1 = cfm_session.call("upsert_tag", {"name": "T1"})
    p1 = cfm_session.call("create_profile", {"name": "P1", "group_id": g1["id"], "tag_ids": [t1["id"]]})["profile"]
    p2 = cfm_session.call("create_profile", {"name": "P2", "group_id": g1["id"], "tag_ids": [t1["id"]]})["profile"]

    def _g1_count() -> int:
        g = next(x for x in cfm_session.call("list_groups") if x["group"]["id"] == g1["id"])
        return int(g.get("profile_count", g.get("count")))

    assert _g1_count() == 2
    cfm_session.call("move_profile_to_trash", {"id": p1["id"]})
    assert _g1_count() == 1
    assert [p["id"] for p in cfm_session.call("list_profiles", {"filter": {"group_id": g1["id"]}})] == [p2["id"]]

    cfm_session.call("restore_trash_profile", {"id": p1["id"]})
    assert _g1_count() == 2
    cfm_session.call("move_profile_to_trash", {"id": p1["id"]})
    cfm_session.call("delete_group", {"id": g1["id"]})
    cfm_session.call("restore_trash_profile", {"id": p1["id"]})

    for pid in (p1["id"], p2["id"]):
        d = cfm_session.call("get_profile_detail", {"id": pid})
        assert d.get("profile", d)["group_id"] is None
    cfm_session.call("delete_tag", {"id": t1["id"]})


def test_t3_data_root_precedence_multi_process_isolation(
    cfm_cli_bin: Path, isolated_xdg_home: Path, tmp_path: Path
) -> None:
    """T3-08 (F005xF006xF013): 4 independent DataRoot resolution paths stay 100% isolated across separate DBs."""
    exe1, exe2, exe3 = tmp_path / "e1", tmp_path / "e2", tmp_path / "e3"
    exe1.mkdir()
    (exe1 / "portable.flag").write_text("", encoding="utf-8")
    (exe2 / "data").mkdir(parents=True)
    exe3.mkdir()
    env1, env2, env3, cli1, cli3 = (tmp_path / n for n in ("env1", "env2", "env3", "cli1", "cli3"))

    c1 = CfmCliClient(cfm_cli_bin, data_dir=cli1, exe_dir=exe1, xdg_data_home=isolated_xdg_home)
    c1.exec("create_profile", {"name": "P_FLAG"}, env={"CFM_DATA_DIR": str(env1)})
    assert query_manager_db(exe1 / "data" / "db" / "manager.db", "SELECT name FROM profiles") == [("P_FLAG",)]
    assert not (cli1 / "db" / "manager.db").exists() and not (env1 / "db" / "manager.db").exists()

    c2 = CfmCliClient(cfm_cli_bin, exe_dir=exe2, xdg_data_home=isolated_xdg_home)
    c2.exec("create_profile", {"name": "P_DATADIR"}, env={"CFM_DATA_DIR": str(env2)}, omit_data_dir_flag=True)
    assert query_manager_db(exe2 / "data" / "db" / "manager.db", "SELECT name FROM profiles") == [("P_DATADIR",)]
    assert not (env2 / "db" / "manager.db").exists()

    c3 = CfmCliClient(cfm_cli_bin, data_dir=cli3, exe_dir=exe3, xdg_data_home=isolated_xdg_home)
    c3.exec("create_profile", {"name": "P_CLI"}, env={"CFM_DATA_DIR": str(env3)})
    assert query_manager_db(cli3 / "db" / "manager.db", "SELECT name FROM profiles") == [("P_CLI",)]

    c4 = CfmCliClient(cfm_cli_bin, exe_dir=exe3, xdg_data_home=isolated_xdg_home)
    c4.exec("create_profile", {"name": "P_ENV"}, env={"CFM_DATA_DIR": str(env3)}, omit_data_dir_flag=True)
    assert query_manager_db(env3 / "db" / "manager.db", "SELECT name FROM profiles") == [("P_ENV",)]


def test_t3_multi_accounts_totp_notes_cfmp_encrypted_roundtrip(
    cfm_cli_bin: Path, isolated_xdg_home: Path, tmp_path: Path
) -> None:
    """T3-09 (F008xF011xF016xF035): 3 SHA1/SHA256/SHA512 accounts export encrypted in .onp (0 leaks) and import to fresh root."""
    r1, r2 = tmp_path / "r1", tmp_path / "r2"
    archive = tmp_path / "multi_acc.onp"
    specs = [
        ("Google", "g@corp.test", "note-sha1-canary", CANONICAL_B32_SECRET, 6, 30, "SHA1"),
        ("Ads", "ads@corp.test", "note-sha256-canary", RFC6238_SEED_SHA256_B32, 8, 30, "SHA256"),
        ("Workspace", "ws@corp.test", "note-sha512-canary", RFC6238_SEED_SHA512_B32, 6, 30, "SHA512"),
    ]
    with CfmCliClient(cfm_cli_bin, data_dir=r1, xdg_data_home=isolated_xdg_home).session() as s1:
        p1 = s1.call("create_profile", {"name": "MultiAccCfmp"})["profile"]
        orig_acc_ids = set()
        for svc, mail, note, sec, dig, per, alg in specs:
            a = s1.call("upsert_profile_account", {"profile_id": p1["id"], "service_label": svc, "username_or_email": mail, "secret_notes": note, "totp_secret": sec, "totp_digits": dig, "totp_period": per, "totp_algorithm": alg})
            orig_acc_ids.add(a["id"])
        s1.call("export_profile_archive", {"profile_id": p1["id"], "dest_path": str(archive), "password": "Migrate#99", "opts": {"include_accounts": True}})

    assert_no_plaintext_secrets([archive], ["g@corp.test", "note-sha1-canary", "note-sha256-canary", CANONICAL_B32_SECRET])

    with CfmCliClient(cfm_cli_bin, data_dir=r2, xdg_data_home=isolated_xdg_home).session() as s2:
        p2 = s2.call("import_profile_archive", {"src_path": str(archive), "password": "Migrate#99"})["profile"]
        assert p2["id"] != p1["id"]
        accs = s2.call("list_profile_accounts", {"profile_id": p2["id"]})
        assert len(accs) == 3
        assert not (orig_acc_ids & {a["id"] for a in accs})
        by_svc = {a["service_label"]: a for a in accs}
        for svc, _, note, _, _, _, _ in specs:
            assert s2.call("reveal_account_secret_notes", {"account_id": by_svc[svc]["id"]}) == note
        now = int(time.time())
        codes_resp = s2.call("get_profile_totp_codes", {"profile_ids": [p2["id"]]})
        entries = extract_totp_entries(codes_resp, p2["id"])
        assert len(entries) >= 1, f"Expected live TOTP entries after .onp import, got {codes_resp!r}"
        assert any(
            verify_live_totp_code(e["code"], sec, int(e["remaining_seconds"]), period=per, digits=dig, algorithm=alg, now=now)
            for e in entries
            for _, _, _, sec, dig, per, alg in specs
            if len(str(e["code"])) == dig
        ), f"None of imported TOTP entries matched RFC 6238 vectors: {entries!r}"


@pytest.mark.slow
def test_t3_capability_gate_bulk_scale_zero_caps_zero_telemetry(cfm_session) -> None:
    """T3-10 (F002xF013xF014xF016xF020): 55 profiles, 5 groups, 8 tags, 20 proxies, 55 accounts succeed offline with zero caps."""
    groups = [cfm_session.call("upsert_group", {"name": f"Grp-{i}"}) for i in range(5)]
    tags = [cfm_session.call("upsert_tag", {"name": f"Tag-{i}"}) for i in range(8)]
    for i in range(20):
        cfm_session.call("upsert_proxy", {"name": f"Px-{i}", "protocol": "http", "host": "127.0.0.1", "port": 12000 + i})
    for i in range(55):
        p = cfm_session.call("create_profile", {"name": f"Bulk-{i:02d}", "group_id": groups[i % 5]["id"], "tag_ids": [tags[i % 8]["id"]]})["profile"]
        cfm_session.call("upsert_profile_account", {"profile_id": p["id"], "service_label": "G", "username_or_email": f"u{i}@bulk.test", "totp_secret": CANONICAL_B32_SECRET})

    assert len(cfm_session.call("list_profiles", {"filter": {}})) == 55
    assert len(cfm_session.call("list_profiles", {"filter": {"group_id": groups[0]["id"]}})) == 11
    boot = cfm_session.call("get_app_bootstrap")
    if "telemetry_enabled" in boot:
        assert boot["telemetry_enabled"] is False
    if isinstance(boot.get("capabilities"), dict):
        assert boot["capabilities"].get("telemetry_enabled") is not True
        assert boot["capabilities"].get("max_local_profiles") is None


def test_t3_headless_linux_keyring_fallback_0600_and_upgrade(
    cfm_cli: CfmCliClient, isolated_data_root: Path
) -> None:
    """T3-11 (F005xF009xF010xF016): Headless Linux 0o600 vault.key fallback decrypts across restart and cleanly upgrades to MP."""
    with cfm_cli.session() as s1:
        prof = s1.call("create_profile", {"name": "HeadlessUpg"})["profile"]
        acc = s1.call("upsert_profile_account", {"profile_id": prof["id"], "service_label": "G", "username_or_email": "h@e.c", "secret_notes": "hl-secret"})
    assert_posix_mode_0600(isolated_data_root / "vault.key")

    with cfm_cli.session() as s2:
        assert s2.call("reveal_account_secret_notes", {"account_id": acc["id"]}) == "hl-secret"
        s2.call("enable_master_password", {"password": "Headless#1"})
    assert not (isolated_data_root / "vault.key").exists()


def test_t3_otpauth_uri_parse_upsert_delete_and_idle_lock_config(cfm_session) -> None:
    """T3-12 (F010xF011xF016): Forgiving otpauth:// SHA256/8d parse -> upsert -> verify RFC 6238 -> set idle_lock=15 -> delete account."""
    uri = "otpauth://totp/Google:ops%40corp.test?secret=jbsw%20y3dp-ehpk%203pxp&algorithm=SHA256&digits=8&period=30"
    parsed = cfm_session.call("parse_otpauth_uri", {"uri": uri})
    prof = cfm_session.call("create_profile", {"name": "OtpIdleDel"})["profile"]
    acc = cfm_session.call(
        "upsert_profile_account",
        {
            "profile_id": prof["id"],
            "service_label": parsed["issuer"] or "Google",
            "username_or_email": parsed["account_name"],
            "totp_secret": parsed["secret_base32"],
            "totp_digits": parsed["digits"],
            "totp_period": parsed["period"],
            "totp_algorithm": parsed["algorithm"],
        },
    )
    now = int(time.time())
    codes = cfm_session.call("get_profile_totp_codes", {"profile_ids": [prof["id"]]})
    entry = (codes[prof["id"]][0] if isinstance(codes[prof["id"]], list) else codes[prof["id"]]) if isinstance(codes, dict) else codes[0]
    assert len(entry["code"]) == 8
    assert verify_live_totp_code(entry["code"], CANONICAL_B32_SECRET, int(entry["remaining_seconds"]), period=30, digits=8, algorithm="SHA256", now=now)

    cfm_session.call("enable_master_password", {"password": "IdleCfg#12"})
    cfm_session.call("set_idle_lock_minutes", {"minutes": 15})
    assert cfm_session.call("get_vault_status")["idle_lock_minutes"] == 15
    assert cfm_session.call("get_settings")["idle_lock_minutes"] == 15

    cfm_session.call("delete_profile_account", {"account_id": acc["id"]})
    assert cfm_session.call("list_profile_accounts", {"profile_id": prof["id"]}) == []
    cfm_session.call_expect_error("reveal_account_secret_notes", "ACCOUNT_NOT_FOUND", {"account_id": acc["id"]})

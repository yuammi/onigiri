"""Tier 4 Scenario T4-02: Master Password Security Incident Lifecycle & Zero-Leak Audit.

Features: F008, F009, F010, F011, F012, F016, F020, F023, F030.
"""

from __future__ import annotations

import hashlib
import time
from pathlib import Path

import pytest

from fixtures.rfc6238_vectors import CANONICAL_B32_SECRET, verify_live_totp_code
from harness.cli_client import CfmCliClient
from harness.fs_sqlite import assert_no_plaintext_secrets, assert_vault_argon2id_params, query_manager_db
from harness.scenarios import extract_totp_entries, launch_and_capture, seed_active_kernel, seed_proxy
from mocks.geoip_server import MockGeoIpServer
from mocks.http_proxy import MockHttpProxy

pytestmark = [pytest.mark.tier4, pytest.mark.slow]


def test_t4_02_master_password_security_incident_lifecycle(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T4-02: Seamless -> MP enable (0 DB re-encryption) -> lock -> brute-force reject -> unlock -> rotate -> zero-leak scan -> disable."""
    db_path = isolated_data_root / "db" / "manager.db"
    env = {"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip"), "RUST_LOG": "debug"}

    def _hash_20_blobs() -> str:
        h = hashlib.sha256()
        for r in query_manager_db(db_path, "SELECT id, hex(password_enc) FROM proxies ORDER BY id"):
            h.update(f"p:{r[0]}:{r[1]}\n".encode())
        for r in query_manager_db(db_path, "SELECT id, hex(secret_notes_enc), hex(totp_secret_enc) FROM profile_accounts ORDER BY id"):
            h.update(f"a:{r[0]}:{r[1]}:{r[2]}\n".encode())
        return h.hexdigest()

    canaries: list[str] = ["InitialVault#2026", "RotatedVault#2026", CANONICAL_B32_SECRET]
    acc_ids: list[tuple[str, str]] = []

    with cfm_cli.session(env=env) as s1:
        seed_active_kernel(s1, tmp_path)
        live_px = seed_proxy(
            s1,
            name="LiveSecPx",
            protocol="http",
            host=mock_http_proxy.host,
            port=mock_http_proxy.port,
            username=mock_http_proxy.username,
            password=mock_http_proxy.password,
            check=True,
        )
        canaries.append(mock_http_proxy.password or "")
        for i in range(9):
            pw = f"PX_INCIDENT_CANARY_{i:02d}"
            canaries.append(pw)
            seed_proxy(s1, name=f"IncPx-{i}", protocol="http", host="127.0.0.1", port=13000 + i, username="u", password=pw)

        prof = s1.call("create_profile", {"name": "IncidentProf", "proxy_id": live_px["id"]})["profile"]
        for i in range(10):
            note = f"NOTE_INCIDENT_CANARY_{i:02d}"
            canaries.append(note)
            a = s1.call(
                "upsert_profile_account",
                {"profile_id": prof["id"], "service_label": f"Svc-{i}", "username_or_email": f"u{i}@inc.test", "secret_notes": note, "totp_secret": CANONICAL_B32_SECRET},
            )
            acc_ids.append((a["id"], note))

        h_before = _hash_20_blobs()

        # Weak password rejected
        s1.call_expect_error("enable_master_password", "WEAK_MASTER_PASSWORD", {"password": ""})
        s1.call_expect_error("enable_master_password", "WEAK_MASTER_PASSWORD", {"password": "123"})

        # Enable Master Password -> 0 DB re-encryption
        s1.call("enable_master_password", {"password": "InitialVault#2026"})
        assert _hash_20_blobs() == h_before
        assert_vault_argon2id_params(isolated_data_root / "vault.meta.json", 65536, 3, 4)

        # Lock -> emit event -> block all sensitive operations
        s1.poll_events()
        s1.call("lock_vault")
        ev = s1.wait_for_event("onigiri://vault-status-changed", lambda p: p.get("unlocked") is False, timeout=5.0)
        assert ev["payload"]["unlocked"] is False

        s1.call_expect_error("reveal_account_secret_notes", "VAULT_LOCKED", {"account_id": acc_ids[0][0]})
        s1.call_expect_error("get_profile_totp_codes", "VAULT_LOCKED", {"profile_ids": [prof["id"]]})
        s1.call_expect_error("launch_profile", "VAULT_LOCKED", {"id": prof["id"], "opts": {"force_ignore_warnings": True}})

        # Wrong password rejected
        s1.call_expect_error("unlock_vault", "INVALID_MASTER_PASSWORD", {"password": "Wrong#1"})
        assert s1.call("get_vault_status")["unlocked"] is False

        # Unlock restores TOTP, notes & proxied launch
        s1.call("unlock_vault", {"password": "InitialVault#2026"})
        assert s1.call("reveal_account_secret_notes", {"account_id": acc_ids[0][0]}) == acc_ids[0][1]
        now = int(time.time())
        totp_resp = s1.call("get_profile_totp_codes", {"profile_ids": [prof["id"]]})
        totp_entries = extract_totp_entries(totp_resp, prof["id"])
        assert len(totp_entries) >= 1, f"Expected live TOTP entries after unlock, got {totp_resp!r}"
        assert verify_live_totp_code(
            totp_entries[0]["code"], CANONICAL_B32_SECRET, int(totp_entries[0]["remaining_seconds"]), now=now
        )
        launch_and_capture(s1, isolated_data_root, prof["id"])
        s1.call("stop_profile", {"id": prof["id"]})

        # Rotate Master Password -> 0 DB re-encryption
        s1.call("change_master_password", {"current": "InitialVault#2026", "next": "RotatedVault#2026"})
        assert _hash_20_blobs() == h_before

    # Restart: old password rejected, rotated unlocks, then disable -> Seamless
    with cfm_cli.session(env=env) as s2:
        s2.call_expect_error("unlock_vault", "INVALID_MASTER_PASSWORD", {"password": "InitialVault#2026"})
        s2.call("unlock_vault", {"password": "RotatedVault#2026"})
        s2.call("disable_master_password", {"current": "RotatedVault#2026"})

    # Zero-leak raw byte audit across DB and logs
    assert_no_plaintext_secrets([isolated_data_root / "db", isolated_data_root / "logs"], canaries)

    with cfm_cli.session(env=env) as s3:
        assert s3.call("get_vault_status")["mode"] == "seamless"
        for aid, expected_note in acc_ids:
            assert s3.call("reveal_account_secret_notes", {"account_id": aid}) == expected_note

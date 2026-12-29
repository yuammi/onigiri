"""Tier 4 Scenario T4-11: Combined Adversarial Security, Supply-Chain Integrity & Zip-Slip Defense.

Features: F008, F012, F017, F018, F019, F025, F027, F028, F033, F035.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from fixtures.rfc6238_vectors import CANONICAL_B32_SECRET, load_properties_v159
from harness.cli_client import CfmCliClient
from harness.fs_sqlite import (
    assert_no_plaintext_secrets,
    build_malicious_cfmp,
    build_xpi,
    tamper_cfmp_byte,
)
from harness.scenarios import browser_data_dir, launch_and_capture, seed_active_kernel
from mocks.fake_camoufox import build_invalid_kernel_zip, build_zip_slip_zip
from mocks.github_releases import MockGitHubReleasesServer

pytestmark = [pytest.mark.tier4, pytest.mark.slow]


def test_t4_11_security_supply_chain_and_zipslip_defense(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_github: MockGitHubReleasesServer, tmp_path: Path
) -> None:
    """T4-11: Triple zip-slip surface (.zip/.xpi/.onp), corrupt SHA-256, decoy font-bundles, .onp tamper, all 65 removed v159 keys stripped, zero policies.json, and zero secret leaks."""
    abs_pwn = tmp_path / "abs_pwned_t411.txt"
    evil_paths = ("../../pwned_t411.txt", str(abs_pwn), r"C:\win_pwned_t411.txt")

    with cfm_cli.session(env={"CFM_GITHUB_API_BASE": mock_github.base_url, "RUST_LOG": "debug"}) as sess:
        # 1. Zip-Slip across ALL 3 archive importers
        for idx, ep in enumerate(evil_paths):
            k_slip, _ = build_zip_slip_zip(tmp_path / f"k_slip_{idx}.zip", evil_entries=(ep,))
            sess.call_expect_error("import_offline_kernel", "ZIP_SLIP_DETECTED", {"zip_path": str(k_slip)}, expected_param_keys=("entry",))

            x_slip = build_xpi(tmp_path / f"x_slip_{idx}.xpi", extra_entries={ep: b"evil"})
            sess.call_expect_error("import_extension_xpi", "ZIP_SLIP_DETECTED", {"xpi_path": str(x_slip)}, expected_param_keys=("entry",))

            c_slip = build_malicious_cfmp(tmp_path / f"c_slip_{idx}.onp", zip_slip_entry=ep)
            sess.call_expect_error("import_profile_archive", "ZIP_SLIP_DETECTED", {"src_path": str(c_slip), "password": None}, expected_param_keys=("entry",))

        assert not abs_pwn.exists()
        assert not (isolated_data_root / "pwned_t411.txt").exists()

        # 2. Supply-chain integrity: font-bundle traps, corrupt SHA-256, missing binary
        rels = sess.call("fetch_remote_kernels", {})
        assert isinstance(rels, list) and len(rels) >= 2, f"Expected >=2 valid remote releases, got {rels!r}"
        versions = {r["version"] for r in rels}
        assert "159.0-beta.43" in versions and "158.0.1-beta.41" in versions
        assert all("font-bundle" not in v and v != "152.0.4-beta.31" for v in versions)

        mock_github.set_corrupt_checksum("camoufox-159.0-beta.43-lin.x86_64.zip", True)
        sess.call_expect_error("download_kernel", "KERNEL_CHECKSUM_MISMATCH", {"version": "159.0-beta.43"}, expected_param_keys=("expected", "actual"))
        mock_github.set_corrupt_checksum("camoufox-159.0-beta.43-lin.x86_64.zip", False)

        bad_k = build_invalid_kernel_zip(tmp_path / "no_bin.zip")
        sess.call_expect_error("import_offline_kernel", "INVALID_KERNEL_ARCHIVE", {"zip_path": str(bad_k)})

        # 3. Install valid kernel & test .onp tamper + bad magic
        seed_active_kernel(sess, tmp_path, version="159.0-beta.43")
        secret_note = "T411_SUPER_SECRET_NOTE"
        prof = sess.call("create_profile", {"name": "SecAuditProf"})["profile"]
        sess.call("upsert_profile_account", {"profile_id": prof["id"], "service_label": "G", "username_or_email": "sec411@ops.test", "secret_notes": secret_note, "totp_secret": CANONICAL_B32_SECRET})

        bad_magic = build_malicious_cfmp(tmp_path / "bad_magic.onp", raw_bytes=b"XXXX\x01\x00invalid")
        sess.call_expect_error("import_profile_archive", "ARCHIVE_INVALID_FORMAT", {"src_path": str(bad_magic), "password": None})

        enc = tmp_path / "sec411.onp"
        sess.call("export_profile_archive", {"profile_id": prof["id"], "dest_path": str(enc), "password": "SecPass#411", "opts": {"include_accounts": True}})
        tamp = tamper_cfmp_byte(enc, tmp_path / "sec411_tamp.onp")
        sess.call_expect_error("import_profile_archive", "ARCHIVE_DECRYPTION_FAILED", {"src_path": str(tamp), "password": "SecPass#411"})

        # 4. ALL 65 removed keys from properties_v159.json stripped + custom user.js preserved + zero policies.json
        _, _, removed_entries = load_properties_v159()
        assert len(removed_entries) == 65
        defaults = {"str": "x", "uint": 1, "int": 1, "double": 1.0, "bool": True, "array": ["x"], "dict": {"a": 1}}
        all_65_overrides = {e["property"]: defaults.get(e["type"], "x") for e in removed_entries}
        sess.call("update_profile", {"id": prof["id"], "req": {"custom_overrides": all_65_overrides}})

        ujs = browser_data_dir(isolated_data_root, prof["id"]) / "user.js"
        ujs.write_text('user_pref("custom.security.keep", true);\n', encoding="utf-8")

        cap = launch_and_capture(sess, isolated_data_root, prof["id"])
        try:
            cfg = cap["camou_config"]["parsed"]
            assert [e["property"] for e in removed_entries if e["property"] in cfg] == []
            assert cap["policies_json_exists"] is False
            assert 'user_pref("custom.security.keep", true);' in ujs.read_text(encoding="utf-8")
            assert secret_note not in " ".join(cap["argv"])
            assert CANONICAL_B32_SECRET not in " ".join(cap["argv"])
        finally:
            sess.call("stop_profile", {"id": prof["id"]})

    # 5. Global zero-leak raw byte audit across DB, logs, and encrypted .onp
    assert_no_plaintext_secrets([isolated_data_root / "db", isolated_data_root / "logs", enc], [secret_note, CANONICAL_B32_SECRET, "SecPass#411"])

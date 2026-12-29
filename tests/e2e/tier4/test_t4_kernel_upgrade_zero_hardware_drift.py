"""Tier 4 Scenario T4-03: Multi-Version Kernel Upgrade with Zero Hardware Drift.

Features: F017, F018, F019, F024, F025, F026, F030.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from harness.cli_client import CfmCliClient
from harness.scenarios import assert_hardware_keys_equal, launch_and_capture
from mocks.github_releases import MockGitHubReleasesServer

pytestmark = [pytest.mark.tier4, pytest.mark.slow]


def test_t4_03_kernel_upgrade_zero_hardware_drift(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_github: MockGitHubReleasesServer
) -> None:
    """T4-03: Range-resume v158 -> launch unpinned A + pinned B -> download v159 -> switch -> UA-only sync with 0 hardware drift."""
    fname_158 = "camoufox-158.0.1-beta.41-lin.x86_64.zip"
    size_158 = mock_github.get_asset_size("v158.0.1-beta.41", fname_158)
    mock_github.interrupt_after_bytes(fname_158, int(size_158 * 0.4), times=1)

    with cfm_cli.session(env={"CFM_GITHUB_API_BASE": mock_github.base_url}) as sess:
        rels = sess.call("fetch_remote_kernels", {})
        vers = {r["version"] for r in rels}
        assert {"158.0.1-beta.41", "159.0-beta.43"} <= vers
        assert "152.0.4-beta.31" not in vers and "font-bundle-v4" not in vers

        sess.call_expect_error("download_kernel", "NETWORK_ERROR", {"version": "158.0.1-beta.41"})
        sess.call("download_kernel", {"version": "158.0.1-beta.41"})
        assert len(mock_github.range_requests_seen) >= 1
        sess.call("set_active_kernel", {"version": "158.0.1-beta.41"})

        prof_a = sess.call("create_profile", {"name": "FollowGlobalA"})["profile"]
        prof_b = sess.call("create_profile", {"name": "PinnedB", "kernel_version": "158.0.1-beta.41"})["profile"]

        cap_a1 = launch_and_capture(sess, isolated_data_root, prof_a["id"])
        cap_b1 = launch_and_capture(sess, isolated_data_root, prof_b["id"])
        sess.call("shutdown_all_running_profiles")

        sess.call("download_kernel", {"version": "159.0-beta.43"})
        assert (isolated_data_root / "kernels" / "camoufox-158.0.1-beta.41").is_dir()

        sess.poll_events()
        sess.call("set_active_kernel", {"version": "159.0-beta.43"})
        ev = sess.wait_for_event("onigiri://kernel-ua-synced", timeout=5.0)
        assert ev["payload"]["affected_profiles"] == 1

        cap_a2 = launch_and_capture(sess, isolated_data_root, prof_a["id"])
        cap_b2 = launch_and_capture(sess, isolated_data_root, prof_b["id"])
        sess.call("shutdown_all_running_profiles")

        # Profile A upgraded to v159 binary & UA, ZERO hardware drift
        assert cap_a2["kernel_version"] == "159.0-beta.43"
        assert "Firefox/158." in cap_a1["camou_config"]["parsed"]["navigator.userAgent"]
        assert "Firefox/159." in cap_a2["camou_config"]["parsed"]["navigator.userAgent"]
        assert "Firefox/159." in cap_a2["camou_config"]["parsed"]["headers.User-Agent"]
        assert_hardware_keys_equal(cap_a1["camou_config"]["parsed"], cap_a2["camou_config"]["parsed"])

        # Profile B stayed pinned on v158 binary & UA, ZERO hardware drift
        assert cap_b2["kernel_version"] == "158.0.1-beta.41"
        assert "Firefox/158." in cap_b2["camou_config"]["parsed"]["navigator.userAgent"]
        assert_hardware_keys_equal(cap_b1["camou_config"]["parsed"], cap_b2["camou_config"]["parsed"])

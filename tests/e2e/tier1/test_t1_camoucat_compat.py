"""Tier 1: Upstream Camoucat rename backward compatibility (decision D03).

Upstream `daijro/camoufox` was renamed to `daijro/camoucat`. Since `v159.0-beta.45` release archives use
the `camoucat-` prefix and the executable is `camoucat-bin` / `camoucat.exe` / `Camoucat.app`. These
opaque-box tests drive `cfm-cli` against the local GitHub Releases mock and verify that renamed and
legacy kernels are both discovered, installed, launched, and coexist without migration.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from harness.cli_client import CfmCliClient
from harness.scenarios import launch_and_capture, seed_active_kernel
from mocks.fake_camoufox import build_fake_kernel_zip
from mocks.github_releases import MockGitHubReleasesServer

pytestmark = pytest.mark.tier1

NEW_VER = "159.0-beta.47"
NEW_TAG = f"v{NEW_VER}"
NEW_ASSET = f"camoucat-{NEW_VER}-lin.x86_64.zip"


def test_fetch_remote_kernels_lists_renamed_camoucat_and_legacy_camoufox_releases(
    cfm_cli: CfmCliClient, mock_github: MockGitHubReleasesServer
) -> None:
    """D03: `camoucat-` prefixed releases are visible (not silently dropped) next to legacy `camoufox-` ones."""
    mock_github.add_camoucat_release(NEW_VER)
    rels = cfm_cli.exec("fetch_remote_kernels", {}, env={"CFM_GITHUB_API_BASE": mock_github.base_url})
    by_ver = {r["version"]: r for r in rels}
    assert NEW_VER in by_ver, f"renamed release dropped: {sorted(by_ver)}"
    assert "159.0-beta.43" in by_ver and "158.0.1-beta.41" in by_ver
    assert all("font-bundle" not in v for v in by_ver)

    new = by_ver[NEW_VER]
    assert new["asset_name"] == NEW_ASSET
    assert new["sha256"] == mock_github.get_asset_sha256(NEW_TAG, NEW_ASSET)
    assert by_ver["159.0-beta.43"]["asset_name"] == "camoufox-159.0-beta.43-lin.x86_64.zip"
    # Release discovery targets the canonical renamed repo directly (no reliance on 301).
    assert any("/repos/daijro/camoucat/releases" in req["path"] for req in mock_github.api_requests)


def test_download_renamed_camoucat_kernel_installs_camoucat_bin_and_launches(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_github: MockGitHubReleasesServer
) -> None:
    """D03: download_kernel of a `camoucat-` asset verifies SHA-256, keeps `kernels/camoufox-<ver>/`, and launches."""
    mock_github.add_camoucat_release(NEW_VER)
    with cfm_cli.session(env={"CFM_GITHUB_API_BASE": mock_github.base_url}) as sess:
        rec = sess.call("download_kernel", {"version": NEW_VER})
        assert rec["version"] == NEW_VER
        assert rec["sha256"] == mock_github.get_asset_sha256(NEW_TAG, NEW_ASSET)
        assert rec["dir_rel_path"] == f"kernels/camoufox-{NEW_VER}"
        assert rec["ubo_rel_path"] and rec["ubo_rel_path"].endswith("addons/UBO")

        kdir = isolated_data_root / "kernels" / f"camoufox-{NEW_VER}"
        bin_path = kdir / "camoucat-bin"
        assert bin_path.is_file() and os.access(bin_path, os.X_OK)
        assert not (kdir / "camoufox-bin").exists()
        meta = json.loads((kdir / "kernel.meta.json").read_text(encoding="utf-8"))
        assert meta["binary_rel_path"] == "camoucat-bin"

        sess.call("set_active_kernel", {"version": NEW_VER})
        prof = sess.call("create_profile", {"name": "CamoucatLaunch"})["profile"]
        cap = launch_and_capture(sess, isolated_data_root, prof["id"])
        try:
            assert cap["kernel_version"] == NEW_VER
            assert cap["executable"].endswith("camoucat-bin"), cap["executable"]
        finally:
            sess.call("stop_profile", {"id": prof["id"]})


def test_offline_import_renamed_camoucat_zip_flat_wrapped_and_user_renamed(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """D03: offline import accepts camoucat zips (flat, single wrapper dir, and user-renamed via application.ini)."""
    flat, _ = build_fake_kernel_zip(
        tmp_path / NEW_ASSET, version=NEW_VER, padding_bytes=4096, binary_stem="camoucat"
    )
    rec = cfm_session.call("import_offline_kernel", {"zip_path": str(flat)})
    assert rec["version"] == NEW_VER

    wrapped, _ = build_fake_kernel_zip(
        tmp_path / "camoucat-159.0-beta.46-lin.x86_64.zip",
        version="159.0-beta.46",
        padding_bytes=4096,
        nested_root_dir="camoucat-159.0-beta.46",
        binary_stem="camoucat",
    )
    assert cfm_session.call("import_offline_kernel", {"zip_path": str(wrapped)})["version"] == "159.0-beta.46"

    renamed, _ = build_fake_kernel_zip(
        tmp_path / "my-browser-download.zip", version="159.0-beta.45", padding_bytes=4096, binary_stem="camoucat"
    )
    assert cfm_session.call("import_offline_kernel", {"zip_path": str(renamed)})["version"] == "159.0-beta.45"

    for ver in (NEW_VER, "159.0-beta.46", "159.0-beta.45"):
        assert (isolated_data_root / "kernels" / f"camoufox-{ver}" / "camoucat-bin").is_file()


def test_legacy_and_renamed_kernels_coexist_pinned_profile_keeps_legacy(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """D03: legacy beta.43 (camoufox-bin) and renamed beta.47 (camoucat-bin) coexist; pins are untouched."""
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43", set_active=True)
    new_zip, _ = build_fake_kernel_zip(
        tmp_path / NEW_ASSET, version=NEW_VER, padding_bytes=4096, binary_stem="camoucat"
    )
    cfm_session.call("import_offline_kernel", {"zip_path": str(new_zip)})

    p_pinned = cfm_session.call("create_profile", {"name": "PinnedLegacy", "kernel_version": "159.0-beta.43"})["profile"]
    p_follow = cfm_session.call("create_profile", {"name": "FollowActive"})["profile"]
    cfm_session.call("set_active_kernel", {"version": NEW_VER})

    cap_a = launch_and_capture(cfm_session, isolated_data_root, p_pinned["id"])
    cap_b = launch_and_capture(cfm_session, isolated_data_root, p_follow["id"])
    try:
        assert cap_a["kernel_version"] == "159.0-beta.43"
        assert cap_a["executable"].endswith("camoufox-bin"), cap_a["executable"]
        assert cap_b["kernel_version"] == NEW_VER
        assert cap_b["executable"].endswith("camoucat-bin"), cap_b["executable"]
    finally:
        cfm_session.call("shutdown_all_running_profiles")

    assert (isolated_data_root / "kernels" / "camoufox-159.0-beta.43" / "camoufox-bin").is_file()
    assert (isolated_data_root / "kernels" / f"camoufox-{NEW_VER}" / "camoucat-bin").is_file()

    # Switching back to the legacy kernel still works.
    cfm_session.call("set_active_kernel", {"version": "159.0-beta.43"})
    active = [k["version"] for k in cfm_session.call("list_installed_kernels") if k["is_active"]]
    assert active == ["159.0-beta.43"]

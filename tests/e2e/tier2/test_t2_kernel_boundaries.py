"""Tier 2 Module 2.3: Kernel Discovery, Download Faults, Checksums, Zip-Slip & Lifecycle Boundaries.

Tests T2-047 through T2-068 (22 tests).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from harness.cli_client import CfmCliClient
from harness.fs_sqlite import query_manager_db
from harness.scenarios import launch_and_capture, seed_active_kernel
from mocks._net import unused_local_port
from mocks.fake_camoufox import build_invalid_kernel_zip, build_zip_slip_zip
from mocks.github_releases import MockGitHubReleasesServer

pytestmark = pytest.mark.tier2


def test_release_filter_rejects_font_bundle_v1_trap_with_camoufox_zip(
    cfm_cli: CfmCliClient, mock_github: MockGitHubReleasesServer
) -> None:
    """T2-047 (F017, E05): font-bundle-v1 trap (containing real camoufox-*.zip assets!) is strictly rejected."""
    rels = cfm_cli.exec("fetch_remote_kernels", {}, env={"CFM_GITHUB_API_BASE": mock_github.base_url})
    assert isinstance(rels, list) and len(rels) >= 2, f"Expected >=2 valid remote releases, got {rels!r}"
    versions = {r["version"] for r in rels}
    assert "152.0.4-beta.31" not in versions
    assert all("font-bundle" not in v for v in versions)
    assert "159.0-beta.43" in versions
    assert "158.0.1-beta.41" in versions


def test_release_filter_rejects_font_bundle_v4_and_draft_releases(
    cfm_cli: CfmCliClient, mock_github: MockGitHubReleasesServer
) -> None:
    """T2-048 (F017, E05): font-bundle-v4, draft releases, and releases missing host platform zip are excluded."""
    mock_github.add_release_missing_host_platform("152.0.2-alpha")
    rels = cfm_cli.exec("fetch_remote_kernels", {}, env={"CFM_GITHUB_API_BASE": mock_github.base_url})
    assert isinstance(rels, list) and len(rels) >= 2, f"Expected >=2 valid remote releases, got {rels!r}"
    versions = {r["version"] for r in rels}
    assert "159.0-beta.43" in versions
    assert "158.0.1-beta.41" in versions
    assert "font-bundle-v4" not in versions
    assert "160.0-draft.1" not in versions
    assert "152.0.2-alpha" not in versions


def test_release_filter_handles_missing_manifest_json_legacy_release(
    cfm_cli: CfmCliClient, mock_github: MockGitHubReleasesServer
) -> None:
    """T2-049 (F017): Valid release lacking manifest.json defaults cleanly to interface=1, ubo=null."""
    mock_github.add_release_without_manifest("155.0-beta.30")
    rels = cfm_cli.exec("fetch_remote_kernels", {}, env={"CFM_GITHUB_API_BASE": mock_github.base_url})
    assert isinstance(rels, list) and len(rels) >= 1
    r155 = next(r for r in rels if r["version"] == "155.0-beta.30")
    assert "interface_version" in r155 and r155["interface_version"] == 1
    assert "manifest" in r155 and r155["manifest"] is None


def test_fetch_remote_kernels_unreachable_api_returns_fetch_failed(cfm_cli: CfmCliClient) -> None:
    """T2-050 (F017, KernelReleaseFetchFailed): Dead loopback API base returns KernelReleaseFetchFailed(source)."""
    dead_port = unused_local_port()
    cfm_cli.exec_expect_error(
        "fetch_remote_kernels",
        "KERNEL_RELEASE_FETCH_FAILED",
        {},
        expected_param_keys=("source",),
        env={"CFM_GITHUB_API_BASE": f"http://127.0.0.1:{dead_port}"},
    )


def test_fetch_remote_kernels_http_500_and_malformed_json(
    cfm_cli: CfmCliClient, mock_github: MockGitHubReleasesServer
) -> None:
    """T2-051 (F017, KernelReleaseFetchFailed): HTTP 500 and malformed JSON both return KernelReleaseFetchFailed(source)."""
    mock_github.set_api_error(500)
    cfm_cli.exec_expect_error(
        "fetch_remote_kernels",
        "KERNEL_RELEASE_FETCH_FAILED",
        {},
        expected_param_keys=("source",),
        env={"CFM_GITHUB_API_BASE": mock_github.base_url},
    )
    mock_github.set_api_error(None, malformed_json=True)
    cfm_cli.exec_expect_error(
        "fetch_remote_kernels",
        "KERNEL_RELEASE_FETCH_FAILED",
        {},
        expected_param_keys=("source",),
        env={"CFM_GITHUB_API_BASE": mock_github.base_url},
    )


def test_download_kernel_sha256_mismatch_rejects_and_cleans_corrupt_file(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_github: MockGitHubReleasesServer
) -> None:
    """T2-052 (F018, KernelChecksumMismatch): Mismatched SHA-256 fails with expected/actual and leaves zero DB row or dir."""
    mock_github.set_corrupt_checksum("camoufox-159.0-beta.43-lin.x86_64.zip", True)
    cfm_cli.exec_expect_error(
        "download_kernel",
        "KERNEL_CHECKSUM_MISMATCH",
        {"version": "159.0-beta.43"},
        expected_param_keys=("expected", "actual"),
        env={"CFM_GITHUB_API_BASE": mock_github.base_url},
    )
    assert cfm_cli.exec("list_installed_kernels") == []
    assert not (isolated_data_root / "kernels" / "camoufox-159.0-beta.43").exists()


def test_download_kernel_mid_stream_disconnect_returns_network_error_and_keeps_part(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_github: MockGitHubReleasesServer
) -> None:
    """T2-053 (F018, NetworkError): Mid-stream TCP cut returns NetworkError(endpoint, reason) and preserves .part/.state.json."""
    fname = "camoufox-159.0-beta.43-lin.x86_64.zip"
    size = mock_github.get_asset_size("v159.0-beta.43", fname)
    mock_github.interrupt_after_bytes(fname, int(size * 0.3), times=1)
    cfm_cli.exec_expect_error(
        "download_kernel",
        "NETWORK_ERROR",
        {"version": "159.0-beta.43"},
        expected_param_keys=("endpoint", "reason"),
        env={"CFM_GITHUB_API_BASE": mock_github.base_url},
    )
    assert list((isolated_data_root / "kernels").rglob("*.part")), "Expected .part preserved for resume"


def test_download_kernel_range_resume_recovers_after_interruption(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_github: MockGitHubReleasesServer
) -> None:
    """T2-054 (F018): Multi-interruption (times=2) HTTP Range resume sends strictly increasing offsets (206), verifies SHA-256, and removes .part/.state.json."""
    fname = "camoufox-159.0-beta.43-lin.x86_64.zip"
    size = mock_github.get_asset_size("v159.0-beta.43", fname)
    assert size > 32768 * 2, f"Expected mock asset > 64 KiB for 2-step resume, got {size}"
    mock_github.interrupt_after_bytes(fname, 32768, times=2)
    env = {"CFM_GITHUB_API_BASE": mock_github.base_url}
    kernels_dir = isolated_data_root / "kernels"

    # Attempt 1: interrupted after 32 KiB -> NetworkError; .part & .state.json preserved
    cfm_cli.exec_expect_error("download_kernel", "NETWORK_ERROR", {"version": "159.0-beta.43"}, env=env)
    parts_1 = list(kernels_dir.rglob("*.part"))
    states_1 = list(kernels_dir.rglob("*.state.json"))
    assert parts_1, "Expected .part file preserved after 1st interruption"
    assert states_1, "Expected .state.json preserved after 1st interruption"
    part_size_1 = parts_1[0].stat().st_size
    assert part_size_1 > 0

    # Attempt 2: resumes with 1st Range header, interrupted again after another 32 KiB -> NetworkError
    cfm_cli.exec_expect_error("download_kernel", "NETWORK_ERROR", {"version": "159.0-beta.43"}, env=env)
    assert len(mock_github.range_requests_seen) >= 1, "Expected Range request on 2nd download attempt"
    assert mock_github.range_requests_seen[0]["status"] == 206
    assert mock_github.range_requests_seen[0]["start"] > 0
    parts_2 = list(kernels_dir.rglob("*.part"))
    assert parts_2, "Expected .part file still preserved after 2nd interruption"
    part_size_2 = parts_2[0].stat().st_size
    assert part_size_2 > part_size_1, f"Expected .part to grow after 2nd partial resume ({part_size_2} <= {part_size_1})"

    # Attempt 3: resumes with strictly higher Range offset and completes cleanly
    rec = cfm_cli.exec("download_kernel", {"version": "159.0-beta.43"}, env=env)
    assert rec["version"] == "159.0-beta.43"
    assert rec["sha256"] == mock_github.get_asset_sha256("v159.0-beta.43", fname)
    assert len(mock_github.range_requests_seen) >= 2, f"Expected >= 2 Range resumes, got {mock_github.range_requests_seen!r}"
    r1, r2 = mock_github.range_requests_seen[0], mock_github.range_requests_seen[1]
    assert r1["status"] == 206 and r2["status"] == 206
    assert r2["start"] > r1["start"] > 0, f"Expected strictly increasing Range offsets: r1={r1!r}, r2={r2!r}"
    assert (kernels_dir / "camoufox-159.0-beta.43" / "camoufox-bin").is_file()
    assert not list(kernels_dir.rglob("*.part"))
    assert not list(kernels_dir.rglob("*.state.json"))


def test_download_kernel_server_ignores_range_returns_200_restarts_cleanly(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_github: MockGitHubReleasesServer
) -> None:
    """T2-055 (F018): If server ignores Range and returns 200 OK full body, downloader truncates .part without corrupting SHA."""
    fname = "camoufox-159.0-beta.43-lin.x86_64.zip"
    size = mock_github.get_asset_size("v159.0-beta.43", fname)
    mock_github.interrupt_after_bytes(fname, int(size * 0.3), times=1)
    env = {"CFM_GITHUB_API_BASE": mock_github.base_url}
    cfm_cli.exec_expect_error("download_kernel", "NETWORK_ERROR", {"version": "159.0-beta.43"}, env=env)

    mock_github.set_ignore_range_200(fname, True)
    rec = cfm_cli.exec("download_kernel", {"version": "159.0-beta.43"}, env=env)
    assert rec["version"] == "159.0-beta.43"
    assert (isolated_data_root / "kernels" / "camoufox-159.0-beta.43" / "camoufox-bin").is_file()


def test_download_kernel_cancel_cleans_state_and_emits_cancelled(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_github: MockGitHubReleasesServer
) -> None:
    """T2-056 (F018, DownloadCancelled): cancel_kernel_download aborts in-flight transfer with DownloadCancelled & phase='cancelled'."""
    from harness.scenarios import wait_until

    mock_github.set_chunk_delay(0.25)
    with cfm_cli.session(env={"CFM_GITHUB_API_BASE": mock_github.base_url}) as sess:
        dl_id, started_at = sess.send_request("download_kernel", {"version": "159.0-beta.43"})
        wait_until(
            lambda: any(r["filename"] == "camoufox-159.0-beta.43-lin.x86_64.zip" for r in mock_github.download_requests),
            timeout=8.0,
            msg="mock GitHub zip download to start",
        )
        sess.call("cancel_kernel_download", {"version": "159.0-beta.43"}, timeout=5.0)
        dl_resp = sess.wait_response(dl_id, "download_kernel", started_at=started_at, timeout=15.0)

        assert dl_resp.ok is False and dl_resp.error is not None
        assert dl_resp.error.code == "DOWNLOAD_CANCELLED"
        assert dl_resp.error.params.get("version") == "159.0-beta.43"

        events = [e["payload"] for e in sess.poll_events() if (e.get("event") or e.get("name")) == "onigiri://kernel-download-progress"]
        assert any(e.get("phase") == "cancelled" for e in events), f"Expected phase='cancelled' event in {events!r}"
        assert not (isolated_data_root / "kernels" / "camoufox-159.0-beta.43").exists()


def test_download_kernel_zip_slip_relative_traversal_blocked(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_github: MockGitHubReleasesServer
) -> None:
    """T2-057 (F018, E15, ZipSlipDetected): Relative ../../ zip-slip inside verified-SHA release zip is blocked."""
    mock_github.replace_asset_with_zip_slip(
        "v159.0-beta.43",
        "camoufox-159.0-beta.43-lin.x86_64.zip",
        evil_entries=("../../escaped_kernel.txt",),
    )
    cfm_cli.exec_expect_error(
        "download_kernel",
        "ZIP_SLIP_DETECTED",
        {"version": "159.0-beta.43"},
        expected_param_keys=("entry",),
        env={"CFM_GITHUB_API_BASE": mock_github.base_url},
    )
    assert not (isolated_data_root / "escaped_kernel.txt").exists()
    assert not (isolated_data_root / "kernels" / "camoufox-159.0-beta.43").exists()


def test_download_kernel_zip_slip_absolute_path_blocked(
    cfm_cli: CfmCliClient, mock_github: MockGitHubReleasesServer, tmp_path: Path
) -> None:
    """T2-058 (F018, E15, ZipSlipDetected): Absolute path entry inside release zip is blocked with zero writes."""
    evil_abs = str(tmp_path / "cfm_evil_kernel_abs.txt")
    mock_github.replace_asset_with_zip_slip(
        "v159.0-beta.43",
        "camoufox-159.0-beta.43-lin.x86_64.zip",
        evil_entries=(evil_abs,),
    )
    cfm_cli.exec_expect_error(
        "download_kernel",
        "ZIP_SLIP_DETECTED",
        {"version": "159.0-beta.43"},
        expected_param_keys=("entry",),
        env={"CFM_GITHUB_API_BASE": mock_github.base_url},
    )
    assert not Path(evil_abs).exists()


def test_offline_import_zip_slip_relative_and_windows_drive_blocked(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-059 (F019, E15, ZipSlipDetected): Offline .zip with ../../../evil.sh or C:\\Windows\\evil.dll returns ZipSlipDetected."""
    for idx, evil in enumerate(("../../../evil.sh", r"C:\Windows\evil.dll")):
        zpath, _ = build_zip_slip_zip(tmp_path / f"slip_{idx}.zip", evil_entries=(evil,))
        cfm_session.call_expect_error(
            "import_offline_kernel",
            "ZIP_SLIP_DETECTED",
            {"zip_path": str(zpath)},
            expected_param_keys=("entry",),
        )
    assert not (isolated_data_root / "evil.sh").exists()


def test_offline_import_non_zip_file_returns_invalid_kernel_archive(cfm_session, tmp_path: Path) -> None:
    """T2-060 (F019, InvalidKernelArchive): Non-zip plaintext or truncated zip returns InvalidKernelArchive(reason)."""
    not_zip = tmp_path / "fake.zip"
    not_zip.write_text("plain text not a zip", encoding="utf-8")
    cfm_session.call_expect_error(
        "import_offline_kernel", "INVALID_KERNEL_ARCHIVE", {"zip_path": str(not_zip)}, expected_param_keys=("reason",)
    )
    trunc = tmp_path / "trunc.zip"
    trunc.write_bytes(b"PK\x03\x04\x14\x00\x00\x00")
    cfm_session.call_expect_error(
        "import_offline_kernel", "INVALID_KERNEL_ARCHIVE", {"zip_path": str(trunc)}, expected_param_keys=("reason",)
    )


def test_offline_import_zip_missing_camoufox_binary_rejected(cfm_session, tmp_path: Path) -> None:
    """T2-061 (F019, InvalidKernelArchive): Valid zip lacking camoufox-bin/camoufox.exe returns InvalidKernelArchive."""
    bad_zip = build_invalid_kernel_zip(tmp_path / "nobin.zip")
    cfm_session.call_expect_error(
        "import_offline_kernel", "INVALID_KERNEL_ARCHIVE", {"zip_path": str(bad_zip)}, expected_param_keys=("reason",)
    )
    assert cfm_session.call("list_installed_kernels") == []


def test_launch_with_no_kernel_installed_returns_kernel_not_installed(
    cfm_session, isolated_data_root: Path
) -> None:
    """T2-062 (F030, F031, KernelNotInstalled): Launching with 0 installed kernels fails with KernelNotInstalled & releases lease."""
    prof = cfm_session.call("create_profile", {"name": "NoKernel"})["profile"]
    cfm_session.call_expect_error(
        "launch_profile", "KERNEL_NOT_INSTALLED", {"id": prof["id"], "opts": {"force_ignore_warnings": True}}
    )
    assert query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT COUNT(*) FROM profile_leases")[0][0] == 0


def test_launch_pinned_missing_kernel_version_returns_kernel_not_found(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-063 (F019, KernelNotFound): Launching a profile pinned to uninstalled version returns KernelNotFound(version)."""
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43")
    prof = cfm_session.call("create_profile", {"name": "BadPin", "kernel_version": "157.0-missing"})["profile"]
    err = cfm_session.call_expect_error(
        "launch_profile",
        "KERNEL_NOT_FOUND",
        {"id": prof["id"], "opts": {"force_ignore_warnings": True}},
        expected_param_keys=("version",),
    )
    assert err.params["version"] == "157.0-missing"
    assert query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT COUNT(*) FROM profile_leases")[0][0] == 0


def test_set_active_and_delete_missing_kernel_returns_kernel_not_found(cfm_session) -> None:
    """T2-064 (F019, KernelNotFound): set_active_kernel and delete_kernel on missing version return KernelNotFound."""
    for cmd in ("set_active_kernel", "delete_kernel"):
        cfm_session.call_expect_error(cmd, "KERNEL_NOT_FOUND", {"version": "0.0.0-missing"}, expected_param_keys=("version",))


def test_launch_with_deleted_kernel_binary_returns_kernel_binary_missing(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-065 (F019, F030, KernelBinaryMissing): Unlinking installed camoufox-bin triggers KernelBinaryMissing(path) & frees lease."""
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43")
    (isolated_data_root / "kernels" / "camoufox-159.0-beta.43" / "camoufox-bin").unlink()
    prof = cfm_session.call("create_profile", {"name": "DeletedBin"})["profile"]
    cfm_session.call_expect_error(
        "launch_profile",
        "KERNEL_BINARY_MISSING",
        {"id": prof["id"], "opts": {"force_ignore_warnings": True}},
        expected_param_keys=("path",),
    )
    assert query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT COUNT(*) FROM profile_leases")[0][0] == 0


def test_delete_kernel_in_use_by_running_profile_blocked(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-066 (F019, KernelInUse): Deleting kernel used by a running profile fails with KernelInUse(version, count='1')."""
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43")
    prof = cfm_session.call("create_profile", {"name": "HoldKernel"})["profile"]
    launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        err = cfm_session.call_expect_error(
            "delete_kernel", "KERNEL_IN_USE", {"version": "159.0-beta.43"}, expected_param_keys=("version", "count")
        )
        assert err.params["version"] == "159.0-beta.43" and int(err.params["count"]) >= 1
        assert (isolated_data_root / "kernels" / "camoufox-159.0-beta.43").is_dir()
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_delete_kernel_allowed_after_running_profile_stops(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T2-067 (F019): Once the profile stops, deleting that kernel version succeeds cleanly."""
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43")
    prof = cfm_session.call("create_profile", {"name": "ReleaseKernel"})["profile"]
    launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    cfm_session.call("stop_profile", {"id": prof["id"]})
    cfm_session.call("delete_kernel", {"version": "159.0-beta.43"})
    assert not (isolated_data_root / "kernels" / "camoufox-159.0-beta.43").exists()


def test_delete_active_kernel_updates_bootstrap_cleanly(cfm_session, tmp_path: Path) -> None:
    """T2-068 (F019): Deleting sole active idle kernel clears list_installed_kernels and sets bootstrap.active_kernel=null."""
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43")
    cfm_session.call("delete_kernel", {"version": "159.0-beta.43"})
    assert cfm_session.call("list_installed_kernels") == []
    assert cfm_session.call("get_app_bootstrap")["active_kernel"] is None

"""Tier 1 Module 1.3: Camoufox Kernel Discovery, Resumable Download, Offline Import & Multi-Version Isolation.

Tests T1-055 through T1-074 (20 tests) covering F017-F019.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from harness.cli_client import CfmCliClient
from harness.scenarios import assert_hardware_keys_equal, launch_and_capture, seed_active_kernel, seed_proxy
from mocks.fake_camoufox import build_fake_kernel_zip
from mocks.github_releases import MockGitHubReleasesServer
from mocks.http_proxy import MockHttpProxy

pytestmark = pytest.mark.tier1


def test_fetch_remote_kernels_filters_platform_and_parses_digest(cfm_cli: CfmCliClient, mock_github: MockGitHubReleasesServer) -> None:
    """T1-055 (F017): fetch_remote_kernels filters out font-bundle traps and strips sha256: prefix from asset digest."""
    rels = cfm_cli.exec("fetch_remote_kernels", {}, env={"CFM_GITHUB_API_BASE": mock_github.base_url})
    assert isinstance(rels, list) and len(rels) >= 2, f"Expected >=2 valid remote releases, got {rels!r}"
    versions = {r["version"] for r in rels}
    assert "159.0-beta.43" in versions
    assert "158.0.1-beta.41" in versions
    assert all("font-bundle" not in r["version"] for r in rels)

    r159 = next(r for r in rels if r["version"] == "159.0-beta.43")
    expected_sha = mock_github.get_asset_sha256("v159.0-beta.43", "camoufox-159.0-beta.43-lin.x86_64.zip")
    assert r159["sha256"] == expected_sha
    assert not r159["sha256"].startswith("sha256:")


def test_fetch_remote_kernels_parses_manifest_ubo_and_interface(cfm_cli: CfmCliClient, mock_github: MockGitHubReleasesServer) -> None:
    """T1-056 (F017): fetch_remote_kernels parses manifest.json interface=1 and ubo metadata."""
    rels = cfm_cli.exec("fetch_remote_kernels", {}, env={"CFM_GITHUB_API_BASE": mock_github.base_url})
    assert isinstance(rels, list) and len(rels) >= 1
    r159 = next(r for r in rels if r["version"] == "159.0-beta.43")
    assert r159["interface_version"] == 1
    manifest = r159["manifest"]
    assert isinstance(manifest, dict)
    assert manifest["interface"] == 1
    ubo = manifest["ubo"]
    assert isinstance(ubo, dict)
    assert ubo["version"] == "1.75.4"
    assert ubo["url"].endswith(".xpi")
    assert len(ubo["sha256"]) == 64


def test_fetch_remote_kernels_fallback_sha256sums_when_no_digest(cfm_cli: CfmCliClient, mock_github: MockGitHubReleasesServer) -> None:
    """T1-057 (F017): When native asset.digest is absent, expected SHA-256 falls back cleanly to SHA256SUMS."""
    mock_github.convert_release_to_sha256sums_only("v159.0-beta.43")
    rels = cfm_cli.exec("fetch_remote_kernels", {}, env={"CFM_GITHUB_API_BASE": mock_github.base_url})
    r159 = next(r for r in rels if r["version"] == "159.0-beta.43")
    expected_sha = mock_github.get_asset_sha256("v159.0-beta.43", "camoufox-159.0-beta.43-lin.x86_64.zip")
    assert r159["sha256"] == expected_sha


def test_fetch_remote_kernels_via_custom_mirror_url(cfm_cli: CfmCliClient, mock_github: MockGitHubReleasesServer, tmp_path: Path) -> None:
    """T1-058 (F017): Custom mirror_url routes release discovery to secondary server leaving primary untouched."""
    with MockGitHubReleasesServer(work_dir=tmp_path / "mirror_gh", padding_bytes=8192) as secondary:
        rels = cfm_cli.exec(
            "fetch_remote_kernels",
            {"mirror_url": secondary.base_url},
            env={"CFM_GITHUB_API_BASE": mock_github.base_url},
        )
        assert len(secondary.api_requests) >= 1
        assert len(mock_github.api_requests) == 0
        assert any(r["version"] == "159.0-beta.43" for r in rels)


def test_fetch_remote_kernels_via_proxy_library_node(
    cfm_cli: CfmCliClient, mock_github: MockGitHubReleasesServer, mock_http_proxy: MockHttpProxy
) -> None:
    """T1-059 (F017, F020): fetch_remote_kernels with proxy_id routes requests through the selected Proxy Library node."""
    with cfm_cli.session(env={"CFM_GITHUB_API_BASE": mock_github.base_url}) as sess:
        px = seed_proxy(
            sess,
            name="GhProxy",
            protocol="http",
            host=mock_http_proxy.host,
            port=mock_http_proxy.port,
            username=mock_http_proxy.username,
            password=mock_http_proxy.password,
        )
        rels = sess.call("fetch_remote_kernels", {"mirror_url": mock_github.base_url, "proxy_id": px["id"]})
        assert any(r["version"] == "159.0-beta.43" for r in rels)
        assert mock_http_proxy.request_count >= 1


def test_download_kernel_happy_path_sha256_extract_and_meta(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_github: MockGitHubReleasesServer
) -> None:
    """T1-060 (F018): download_kernel verifies SHA-256, extracts executable camoufox-bin, and writes kernel.meta.json."""
    with cfm_cli.session(env={"CFM_GITHUB_API_BASE": mock_github.base_url}) as sess:
        rec = sess.call("download_kernel", {"version": "159.0-beta.43"})
        assert rec["version"] == "159.0-beta.43"
        expected_sha = mock_github.get_asset_sha256("v159.0-beta.43", "camoufox-159.0-beta.43-lin.x86_64.zip")
        assert rec["sha256"] == expected_sha

    kdir = isolated_data_root / "kernels" / "camoufox-159.0-beta.43"
    bin_path = kdir / "camoufox-bin"
    assert bin_path.is_file() and os.access(bin_path, os.X_OK)
    assert (kdir / "kernel.meta.json").is_file()


def test_download_kernel_emits_progress_events_all_phases(
    cfm_cli: CfmCliClient, mock_github: MockGitHubReleasesServer
) -> None:
    """T1-061 (F018): download_kernel emits onigiri://kernel-download-progress across downloading, verifying, extracting, completed."""
    with cfm_cli.session(env={"CFM_GITHUB_API_BASE": mock_github.base_url}) as sess:
        sess.call("download_kernel", {"version": "159.0-beta.43"})
        events = [e["payload"] for e in sess.poll_events() if (e.get("event") or e.get("name")) == "onigiri://kernel-download-progress"]
        phases = [p["phase"] for p in events]
        assert "downloading" in phases
        assert "verifying" in phases
        assert "extracting" in phases
        assert "completed" in phases
        dl_bytes = [p["downloaded_bytes"] for p in events if p["phase"] == "downloading"]
        assert dl_bytes == sorted(dl_bytes)


def test_download_kernel_auto_activates_first_installed_kernel(
    cfm_cli: CfmCliClient, mock_github: MockGitHubReleasesServer
) -> None:
    """T1-062 (F018, F019): First installed kernel auto-activates and appears as active_kernel in bootstrap."""
    with cfm_cli.session(env={"CFM_GITHUB_API_BASE": mock_github.base_url}) as sess:
        sess.call("download_kernel", {"version": "159.0-beta.43"})
        installed = sess.call("list_installed_kernels")
        assert len(installed) == 1 and installed[0]["is_active"] is True
        boot = sess.call("get_app_bootstrap")
        assert boot["active_kernel"]["version"] == "159.0-beta.43"


def test_download_kernel_via_mirror_url_and_proxy_node(
    cfm_cli: CfmCliClient, mock_github: MockGitHubReleasesServer, mock_http_proxy: MockHttpProxy
) -> None:
    """T1-063 (F018): download_kernel routes zip transfer through mirror_url and selected proxy_id."""
    with cfm_cli.session(env={"CFM_GITHUB_API_BASE": mock_github.base_url}) as sess:
        px = seed_proxy(
            sess,
            name="DlProxy",
            protocol="http",
            host=mock_http_proxy.host,
            port=mock_http_proxy.port,
            username=mock_http_proxy.username,
            password=mock_http_proxy.password,
        )
        rec = sess.call(
            "download_kernel",
            {"version": "159.0-beta.43", "mirror_url": mock_github.mirror_url("/mirror"), "proxy_id": px["id"]},
        )
        assert rec["version"] == "159.0-beta.43"
        assert mock_http_proxy.request_count >= 1


def test_download_kernel_http_range_resume_from_partial_file(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_github: MockGitHubReleasesServer
) -> None:
    """T1-064 (F018): Interrupted download resumes via HTTP Range: bytes=<offset>- (206) and cleans .part/.state.json."""
    fname = "camoufox-159.0-beta.43-lin.x86_64.zip"
    size = mock_github.get_asset_size("v159.0-beta.43", fname)
    mock_github.interrupt_after_bytes(fname, int(size * 0.4), times=1)

    with cfm_cli.session(env={"CFM_GITHUB_API_BASE": mock_github.base_url}) as sess:
        sess.call_expect_error("download_kernel", "NETWORK_ERROR", {"version": "159.0-beta.43"})
        rec = sess.call("download_kernel", {"version": "159.0-beta.43"})
        assert rec["version"] == "159.0-beta.43"

    assert len(mock_github.range_requests_seen) >= 1
    assert mock_github.range_requests_seen[0]["status"] == 206
    assert not list((isolated_data_root / "kernels").rglob("*.part"))
    assert not list((isolated_data_root / "kernels").rglob("*.state.json"))


def test_import_offline_kernel_valid_zip_extracts_and_registers(
    cfm_session, isolated_data_root: Path, fake_camoufox_zip: tuple[Path, str]
) -> None:
    """T1-065 (F019): import_offline_kernel validates zip, writes offline kernel.meta.json, and discovers ubo_rel_path."""
    zip_path, sha = fake_camoufox_zip
    rec = cfm_session.call("import_offline_kernel", {"zip_path": str(zip_path)})
    assert rec["version"] == "159.0-beta.43"
    assert rec["sha256"] == sha
    assert rec["source"] == "offline"
    assert rec["ubo_rel_path"] is not None

    meta_path = isolated_data_root / "kernels" / "camoufox-159.0-beta.43" / "kernel.meta.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert meta["source"] == "offline"
    assert meta["sha256"] == sha


def test_import_offline_kernel_nested_single_root_folder_layout(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-066 (F019): Offline zip wrapped in a single root folder imports cleanly and launches."""
    zip_path, _ = build_fake_kernel_zip(
        tmp_path / "camoufox-159.0-beta.43-lin.x86_64.zip",
        version="159.0-beta.43",
        padding_bytes=4096,
        nested_root_dir="camoufox-159.0-beta.43",
    )
    rec = cfm_session.call("import_offline_kernel", {"zip_path": str(zip_path)})
    cfm_session.call("set_active_kernel", {"version": rec["version"]})
    prof = cfm_session.call("create_profile", {"name": "NestedLaunch"})["profile"]
    cap = launch_and_capture(cfm_session, isolated_data_root, prof["id"])
    try:
        assert cap["kernel_version"] == "159.0-beta.43"
    finally:
        cfm_session.call("stop_profile", {"id": prof["id"]})


def test_multi_version_kernel_side_by_side_isolation(cfm_session, isolated_data_root: Path, tmp_path: Path) -> None:
    """T1-067 (F019): Importing 158 and 159 keeps both kernel directories isolated side-by-side."""
    seed_active_kernel(cfm_session, tmp_path, version="158.0.1-beta.41", set_active=True)
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43", set_active=False)

    installed = cfm_session.call("list_installed_kernels")
    assert {k["version"] for k in installed} == {"158.0.1-beta.41", "159.0-beta.43"}
    assert (isolated_data_root / "kernels" / "camoufox-158.0.1-beta.41").is_dir()
    assert (isolated_data_root / "kernels" / "camoufox-159.0-beta.43").is_dir()


def test_set_active_kernel_switches_global_default_and_emits_ua_sync(cfm_session, tmp_path: Path) -> None:
    """T1-068 (F019, F026): set_active_kernel switches sole active kernel and emits onigiri://kernel-ua-synced."""
    seed_active_kernel(cfm_session, tmp_path, version="158.0.1-beta.41", set_active=True)
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43", set_active=False)
    cfm_session.call("create_profile", {"name": "Follow1"})
    cfm_session.call("create_profile", {"name": "Follow2"})
    cfm_session.poll_events()

    cfm_session.call("set_active_kernel", {"version": "159.0-beta.43"})
    installed = cfm_session.call("list_installed_kernels")
    active = [k["version"] for k in installed if k["is_active"]]
    assert active == ["159.0-beta.43"]

    ev = cfm_session.wait_for_event("onigiri://kernel-ua-synced", timeout=5.0)
    assert ev["payload"]["new_version"] == "159.0-beta.43"
    assert ev["payload"]["old_version"] == "158.0.1-beta.41"
    assert ev["payload"]["affected_profiles"] == 2


def test_per_profile_kernel_pin_isolated_from_global_switch(
    cfm_session, isolated_data_root: Path, tmp_path: Path
) -> None:
    """T1-069 (F019, F030): Pinned profile keeps executing v158 while unpinned profile switches to v159."""
    seed_active_kernel(cfm_session, tmp_path, version="158.0.1-beta.41", set_active=True)
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43", set_active=False)

    p_pinned = cfm_session.call("create_profile", {"name": "Pinned158", "kernel_version": "158.0.1-beta.41"})["profile"]
    p_global = cfm_session.call("create_profile", {"name": "GlobalFollow"})["profile"]
    cfm_session.call("set_active_kernel", {"version": "159.0-beta.43"})

    cap_a = launch_and_capture(cfm_session, isolated_data_root, p_pinned["id"])
    cap_b = launch_and_capture(cfm_session, isolated_data_root, p_global["id"])
    try:
        assert cap_a["kernel_version"] == "158.0.1-beta.41"
        assert cap_b["kernel_version"] == "159.0-beta.43"
    finally:
        cfm_session.call("shutdown_all_running_profiles")


def test_delete_unused_kernel_removes_directory_and_db_row(cfm_session, isolated_data_root: Path, tmp_path: Path) -> None:
    """T1-070 (F019): delete_kernel deletes unused kernel directory and DB record leaving active kernel intact."""
    seed_active_kernel(cfm_session, tmp_path, version="158.0.1-beta.41", set_active=False)
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43", set_active=True)

    cfm_session.call("delete_kernel", {"version": "158.0.1-beta.41"})
    assert not (isolated_data_root / "kernels" / "camoufox-158.0.1-beta.41").exists()
    assert [k["version"] for k in cfm_session.call("list_installed_kernels")] == ["159.0-beta.43"]


def test_kernel_ubo_path_discovered_from_extracted_addons_ubo(cfm_session, tmp_path: Path) -> None:
    """T1-071 (F019, F033): Imported kernel discovers relative addons/UBO path automatically."""
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43", include_ubo=True)
    k = cfm_session.call("list_installed_kernels")[0]
    assert k["ubo_rel_path"] and "addons/UBO" in k["ubo_rel_path"]


def test_kernel_meta_json_fields_and_firefox_major_parsing(cfm_session, isolated_data_root: Path, tmp_path: Path) -> None:
    """T1-072 (F018, F019): kernel.meta.json stores version, firefox_major=159, 64-hex sha256, source, installed_at."""
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43")
    meta = json.loads((isolated_data_root / "kernels" / "camoufox-159.0-beta.43" / "kernel.meta.json").read_text(encoding="utf-8"))
    assert meta["version"] == "159.0-beta.43"
    assert meta["firefox_major"] == 159
    assert len(meta["sha256"]) == 64
    assert meta["source"] in ("offline", "github", "mirror")
    assert int(meta["installed_at"]) > 0


def test_kernel_settings_persist_custom_mirror_and_download_proxy(
    cfm_cli: CfmCliClient, mock_github: MockGitHubReleasesServer, mock_http_proxy: MockHttpProxy
) -> None:
    """T1-073 (F017, F018, F040): kernel_mirror_url and kernel_download_proxy_id persist across restart and are honored."""
    with cfm_cli.session() as sess:
        px = seed_proxy(
            sess,
            name="CfgPx",
            protocol="http",
            host=mock_http_proxy.host,
            port=mock_http_proxy.port,
            username=mock_http_proxy.username,
            password=mock_http_proxy.password,
        )
        sess.call(
            "update_settings",
            {"patch": {"kernel_mirror_url": mock_github.base_url, "kernel_download_proxy_id": px["id"]}},
        )

    with cfm_cli.session() as sess2:
        st = sess2.call("get_settings")
        assert st["kernel_mirror_url"] == mock_github.base_url
        assert st["kernel_download_proxy_id"] == px["id"]
        rels = sess2.call("fetch_remote_kernels", {})
        assert isinstance(rels, list) and any(r["version"] == "159.0-beta.43" for r in rels)
        assert len(mock_github.api_requests) >= 1
        assert mock_http_proxy.request_count >= 1, (
            "Persisted kernel_download_proxy_id was bypassed during fetch_remote_kernels"
        )


def test_kernel_upgrade_does_not_mutate_pinned_hardware_json(cfm_session, tmp_path: Path) -> None:
    """T1-074 (F019, F026): Switching global active kernel syncs ONLY Firefox UA version while keeping pinned hardware immutable."""
    seed_active_kernel(cfm_session, tmp_path, version="158.0.1-beta.41", set_active=True)
    seed_active_kernel(cfm_session, tmp_path, version="159.0-beta.43", set_active=False)
    prof = cfm_session.call("create_profile", {"name": "NoDrift"})["profile"]
    hw_before = cfm_session.call("get_profile_detail", {"id": prof["id"]})["fingerprint"]["hardware"]

    cfm_session.call("set_active_kernel", {"version": "159.0-beta.43"})
    hw_after = cfm_session.call("get_profile_detail", {"id": prof["id"]})["fingerprint"]["hardware"]

    assert {k: v for k, v in hw_after.items() if k != "properties"} == {
        k: v for k, v in hw_before.items() if k != "properties"
    }
    props_before = hw_before["properties"]
    props_after = hw_after["properties"]
    ua_keys = {"navigator.userAgent", "headers.User-Agent"}
    assert {k: v for k, v in props_after.items() if k not in ua_keys} == {
        k: v for k, v in props_before.items() if k not in ua_keys
    }
    assert_hardware_keys_equal(props_before, props_after)

    ua_before = props_before["navigator.userAgent"]
    ua_after = props_after["navigator.userAgent"]
    assert "Firefox/158.0" in ua_before and "rv:158.0" in ua_before
    assert "Firefox/159.0" in ua_after and "rv:159.0" in ua_after
    assert ua_after.replace("159.0", "158.0") == ua_before

    assert ("headers.User-Agent" in props_before) == ("headers.User-Agent" in props_after)
    if "headers.User-Agent" in props_before:
        hua_before = props_before["headers.User-Agent"]
        hua_after = props_after["headers.User-Agent"]
        assert "Firefox/159.0" in hua_after and "rv:159.0" in hua_after
        assert hua_after.replace("159.0", "158.0") == hua_before

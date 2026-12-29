"""Tier 4 Scenario T4-08: Air-Gapped Offline Kernel, Synthetic Synthetic `.mmdb` GeoIP & Strict Proxy Launch.

Features: F019, F021, F023, F027, F028, F030, F031, F032, F033.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from fixtures.sample_cookies import cookie_editor_json_payload
from harness.cli_client import CfmCliClient
from harness.fs_sqlite import build_xpi
from harness.mmdb_builder import GeoIpCityEntry, build_synthetic_geoip_mmdb
from harness.scenarios import (
    launch_and_capture,
    parse_user_js_prefs,
    seed_active_kernel,
    seed_proxy,
)
from mocks.geoip_server import IP_ONLY_US, MockGeoIpServer
from mocks.http_proxy import MockHttpProxy

pytestmark = [pytest.mark.tier4, pytest.mark.slow]


def test_t4_08_airgapped_offline_kernel_and_geoip(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T4-08: Air-gapped GitHub base + offline kernel .zip + synthetic .mmdb + LAN IP-echo + strict proxy + cookies + .xpi launch."""
    # Point GitHub API to dead port 1 (strictly air-gapped from internet); local LAN echo returns IP-only so .mmdb resolves offline!
    mock_geoip.add_route("/lan-ip", IP_ONLY_US)
    env = {
        "CFM_GITHUB_API_BASE": "http://127.0.0.1:1",
        "CFM_GEOIP_ENDPOINTS": mock_geoip.url("/lan-ip"),
    }
    mmdb_src = build_synthetic_geoip_mmdb(
        tmp_path / "airgap_city.mmdb",
        entries=[GeoIpCityEntry("198.51.100.4/32", "US", "United States", "New York", "America/New_York", 40.7128, -74.0060)],
    )

    with cfm_cli.session(env=env) as sess:
        assert sess.call("get_geoip_status")["available"] is False

        # Offline kernel import works with zero internet
        seed_active_kernel(sess, tmp_path, version="159.0-beta.43")
        assert (isolated_data_root / "kernels" / "camoufox-159.0-beta.43" / "kernel.meta.json").is_file()

        # Import synthetic synthetic .mmdb
        sess.call("import_geoip_mmdb", {"src_path": str(mmdb_src)})
        assert (isolated_data_root / "geoip" / "geoip.mmdb").is_file()
        assert sess.call("get_geoip_status")["available"] is True

        sess.call("update_settings", {"patch": {"strict_proxy_mode": True}})
        px = seed_proxy(
            sess,
            name="AirgapLanPx",
            protocol="http",
            host=mock_http_proxy.host,
            port=mock_http_proxy.port,
            username=mock_http_proxy.username,
            password=mock_http_proxy.password,
            check=True,
        )
        assert px["last_country"] == "US" and px["last_city"] == "New York" and px["last_timezone"] == "America/New_York"

        ext = sess.call("import_extension_xpi", {"xpi_path": str(build_xpi(tmp_path / "offline_ext.xpi"))})
        prof = sess.call("create_profile", {"name": "AirgapProf", "proxy_id": px["id"]})["profile"]
        sess.call("set_profile_extensions", {"profile_id": prof["id"], "extension_ids": [ext["id"]], "ubo_enabled": True})
        sess.call("import_profile_cookies", {"profile_id": prof["id"], "format": "json", "mode": "merge", "content": cookie_editor_json_payload()})

        cap = launch_and_capture(sess, isolated_data_root, prof["id"])
        try:
            prefs = parse_user_js_prefs(cap["user_js_content"])
            assert prefs.get("network.proxy.type") == 1
            assert prefs.get("network.proxy.socks_remote_dns") is True
            assert prefs.get("network.trr.mode") == 5
            assert cap["camou_config"]["contiguous"] is True
            assert cap["camou_config"]["parsed"]["timezone"] == "America/New_York"
        finally:
            sess.call("stop_profile", {"id": prof["id"]})

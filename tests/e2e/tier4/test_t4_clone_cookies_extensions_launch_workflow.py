"""Tier 4 Scenario T4-05: Profile Clone, Native Cookies v17, .xpi Extensions & Concurrent Launch Workflow.

Features: F022, F023, F024, F026, F030, F032, F033, F034.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from fixtures.sample_cookies import cookie_editor_json_payload, netscape_cookies_payload
from harness.cli_client import CfmCliClient
from harness.fs_sqlite import build_xpi, inspect_firefox_cookies_db
from harness.scenarios import browser_data_dir, extract_bridge_port, launch_and_capture, seed_active_kernel, seed_proxy
from mocks.geoip_server import MockGeoIpServer
from mocks.http_proxy import MockHttpProxy

pytestmark = [pytest.mark.tier4, pytest.mark.slow]


def test_t4_05_clone_cookies_extensions_launch_workflow(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T4-05: Localized MV3 + MV2 .xpi -> JSON+Netscape v17 cookies -> Clone (distinct GPU, shared proxy) -> concurrent launch."""
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}) as sess:
        seed_active_kernel(sess, tmp_path, version="159.0-beta.43")
        mv3 = sess.call(
            "import_extension_xpi",
            {
                "xpi_path": str(
                    build_xpi(
                        tmp_path / "mv3.xpi",
                        manifest={
                            "manifest_version": 3,
                            "name": "__MSG_name__",
                            "version": "3.0.1",
                            "default_locale": "en",
                            "browser_specific_settings": {"gecko": {"id": "mv3-t405@camoufox.test"}},
                        },
                        locales={"en": {"name": {"message": "Ads Pixel Helper"}}},
                        include_icon=True,
                    )
                )
            },
        )
        mv2 = sess.call(
            "import_extension_xpi",
            {
                "xpi_path": str(
                    build_xpi(
                        tmp_path / "mv2.xpi",
                        manifest={"manifest_version": 2, "name": "Legacy MV2", "version": "2.0.0", "applications": {"gecko": {"id": "{bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb}"}}},
                    )
                )
            },
        )
        assert mv3["name"] == "Ads Pixel Helper"
        sess.call("set_extension_default", {"id": mv3["id"], "enabled": True})

        px1 = seed_proxy(sess, name="CloneProxy", protocol="http", host=mock_http_proxy.host, port=mock_http_proxy.port, username=mock_http_proxy.username, password=mock_http_proxy.password, check=True)
        prof_a = sess.call("create_profile", {"name": "MasterProfileA", "proxy_id": px1["id"], "ubo_enabled": True})["profile"]
        sess.call("set_profile_extensions", {"profile_id": prof_a["id"], "extension_ids": [mv3["id"], mv2["id"]], "ubo_enabled": True})

        sess.call("import_profile_cookies", {"profile_id": prof_a["id"], "format": "json", "mode": "merge", "content": cookie_editor_json_payload()})
        sess.call("import_profile_cookies", {"profile_id": prof_a["id"], "format": "netscape", "mode": "merge", "content": netscape_cookies_payload()})

        snap_a = inspect_firefox_cookies_db(browser_data_dir(isolated_data_root, prof_a["id"]) / "cookies.sqlite")
        assert snap_a.user_version == 17 and snap_a.by_name("UNSET_SS")["sameSite"] == 256
        assert snap_a.by_name("SID")["expiry"] > 1_700_000_000_000
        assert snap_a.by_name("SID")["updateTime"] > 1_700_000_000_000_000

        prof_b = sess.call(
            "clone_profile",
            {"id": prof_a["id"], "opts": {"new_name": "ClonedProfileB", "copy_cookies": True, "copy_proxy": True, "copy_extensions": True}},
        )["profile"]
        sess.call("set_profile_extensions", {"profile_id": prof_b["id"], "extension_ids": [mv3["id"], mv2["id"]], "ubo_enabled": False})

        da = sess.call("get_profile_detail", {"id": prof_a["id"]})
        db = sess.call("get_profile_detail", {"id": prof_b["id"]})
        assert prof_b["id"] != prof_a["id"]
        assert db["fingerprint"]["preset_id"] != da["fingerprint"]["preset_id"]
        assert sess.call("get_proxy_usage", {"id": px1["id"]})["count"] == 2
        exported_cookies = json.loads(sess.call("export_profile_cookies", {"profile_id": prof_b["id"], "format": "json"}))
        assert isinstance(exported_cookies, list) and len(exported_cookies) >= 1 and any(c["name"] == "SID" for c in exported_cookies)

        cap_a = launch_and_capture(sess, isolated_data_root, prof_a["id"])
        cap_b = launch_and_capture(sess, isolated_data_root, prof_b["id"])
        try:
            assert cap_a["pid"] != cap_b["pid"]
            port_a = extract_bridge_port(cap_a, isolated_data_root / "db" / "manager.db", prof_a["id"])
            port_b = extract_bridge_port(cap_b, isolated_data_root / "db" / "manager.db", prof_b["id"])
            assert port_a != port_b

            ubo_p = (isolated_data_root / "kernels" / "camoufox-159.0-beta.43" / "addons" / "UBO").resolve()
            mv3_p = (isolated_data_root / mv3["dir_rel_path"]).resolve()
            mv2_p = (isolated_data_root / mv2["dir_rel_path"]).resolve()

            a_addons = {Path(x).resolve() for x in cap_a["camou_config"]["parsed"]["addons"]}
            b_addons = {Path(x).resolve() for x in cap_b["camou_config"]["parsed"]["addons"]}
            assert {ubo_p, mv3_p, mv2_p} <= a_addons
            assert {mv3_p, mv2_p} <= b_addons and ubo_p not in b_addons
        finally:
            sess.call("shutdown_all_running_profiles")

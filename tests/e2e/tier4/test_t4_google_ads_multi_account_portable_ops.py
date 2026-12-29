"""Tier 4 Scenario T4-01: Google Ads Multi-Account Portable Operations & USB Folder Relocation.

Features: F005, F006, F008, F009, F011, F013, F014, F016, F019, F020, F021, F022, F023, F024, F026, F030.
"""

from __future__ import annotations

import json
import shutil
import time
from pathlib import Path

import pytest

from fixtures.rfc6238_vectors import CANONICAL_B32_SECRET, verify_live_totp_code
from harness.cli_client import CfmCliClient
from harness.fs_sqlite import assert_all_db_paths_relative
from harness.scenarios import (
    extract_bridge_port,
    launch_and_capture,
    probe_http_through_proxy,
    seed_active_kernel,
)
from mocks.echo_server import HttpEchoServer
from mocks.geoip_server import MockGeoIpServer, US_NEW_YORK
from mocks.http_proxy import MockHttpProxy
from mocks.socks5_proxy import MockSocks5Proxy

pytestmark = [pytest.mark.tier4, pytest.mark.slow]


def test_t4_01_google_ads_multi_account_portable_ops(
    cfm_cli_bin: Path, isolated_xdg_home: Path, mock_echo: HttpEchoServer, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T4-01: Full Portable USB lifecycle: groups, tags, batch proxies, healthcheck, 5 2FA profiles, relocation, relaunch."""
    usb_v1 = tmp_path / "usb_drive_v1"
    usb_v2 = tmp_path / "usb_drive_v2"
    usb_v1.mkdir()
    (usb_v1 / "portable.flag").write_text("", encoding="utf-8")
    mock_geoip.add_route("/ny", US_NEW_YORK)

    with (
        MockHttpProxy(username="u1", password="p1") as p_http1,
        MockSocks5Proxy(username="u2", password="p2") as p_socks2,
        MockHttpProxy(username="u3", password="p3") as p_http3,
        MockHttpProxy() as p_http4,
    ):
        env = {"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/ny")}
        c1 = CfmCliClient(cfm_cli_bin, exe_dir=usb_v1, xdg_data_home=isolated_xdg_home)
        with c1.session(env=env, omit_data_dir_flag=True) as s1:
            boot = s1.call("get_app_bootstrap")
            assert boot["runtime_mode"] == "portable"
            assert boot["vault_status"]["portable_unprotected"] is True
            assert (usb_v1 / "data" / "vault.key").is_file()

            seed_active_kernel(s1, tmp_path, version="159.0-beta.43")
            g_ads = s1.call("upsert_group", {"name": "Google Ads", "sort_order": 1})
            g_yt = s1.call("upsert_group", {"name": "YouTube", "sort_order": 2})
            t_t1 = s1.call("upsert_tag", {"name": "Tier1"})
            t_wu = s1.call("upsert_tag", {"name": "Warmup"})
            t_ca = s1.call("upsert_tag", {"name": "ClientA"})

            batch_raw = "\n".join(
                [
                    "# Agency proxy pool",
                    "",
                    f"http://u1:p1@{p_http1.host}:{p_http1.port}",
                    f"socks5://u2:p2@{p_socks2.host}:{p_socks2.port}",
                    f"{p_http3.host}:{p_http3.port}:u3:p3",
                    f"{p_http4.host}:{p_http4.port}",
                    f"http://u1:p1@{p_http1.host}:{p_http1.port}",  # duplicate
                    "ftp://invalid-scheme@127.0.0.1:21",  # invalid
                ]
            )
            imp = s1.call("batch_import_proxies", {"raw_text": batch_raw})
            assert len(imp["imported"]) == 4 and imp["duplicates"] == 1 and len(imp["errors"]) == 1

            s1.poll_events()
            s1.call("check_all_proxies")
            check_evs = [e for e in s1.poll_events() if (e.get("event") or e.get("name")) == "onigiri://proxy-check-progress"]
            assert len(check_evs) >= 4

            proxies = s1.call("list_proxies")
            assert len(proxies) == 4
            assert all(str(p["health_status"]).lower() == "ok" for p in proxies)
            http_proxies = [p for p in proxies if str(p["protocol"]).lower() == "http"]
            assert len(http_proxies) == 3, f"Expected 3 HTTP proxies, got {proxies!r}"
            shared_proxy = http_proxies[0]
            second_proxy = http_proxies[1]

            profiles = []
            accounts = []
            for idx in range(5):
                px_id = shared_proxy["id"] if idx < 2 else second_proxy["id"]
                grp_id = g_ads["id"] if idx < 3 else g_yt["id"]
                tag_ids = [t_t1["id"], t_ca["id"]] if idx % 2 == 0 else [t_wu["id"]]
                p = s1.call("create_profile", {"name": f"AdsAcct-{idx + 1}", "group_id": grp_id, "tag_ids": tag_ids, "proxy_id": px_id})["profile"]
                a = s1.call(
                    "upsert_profile_account",
                    {
                        "profile_id": p["id"],
                        "service_label": "Google Ads",
                        "username_or_email": f"ads{idx + 1}@agency.test",
                        "secret_notes": f"recovery-codes-{idx + 1}",
                        "totp_secret": CANONICAL_B32_SECRET,
                    },
                )
                profiles.append(p)
                accounts.append(a)

            usage = s1.call("get_proxy_usage", {"id": shared_proxy["id"]})
            assert usage["count"] == 2 and set(usage["profile_names"]) == {"AdsAcct-1", "AdsAcct-2"}

        # Verify strictly relative paths before moving USB folder
        assert_all_db_paths_relative(usb_v1 / "data" / "db" / "manager.db", forbidden_prefixes=(str(usb_v1),))
        shutil.move(str(usb_v1), str(usb_v2))

        c2 = CfmCliClient(cfm_cli_bin, exe_dir=usb_v2, xdg_data_home=isolated_xdg_home)
        with c2.session(env=env, omit_data_dir_flag=True) as s2:
            assert len(s2.call("list_profiles", {"filter": {}})) == 5
            assert len(s2.call("list_groups")) == 2
            assert len(s2.call("list_tags")) == 3
            assert len(s2.call("list_proxies")) == 4

            now = int(time.time())
            for idx, (p, a) in enumerate(zip(profiles, accounts, strict=True)):
                assert s2.call("reveal_account_secret_notes", {"account_id": a["id"]}) == f"recovery-codes-{idx + 1}"
                codes = s2.call("get_profile_totp_codes", {"profile_ids": [p["id"]]})
                entry = (codes[p["id"]][0] if isinstance(codes[p["id"]], list) else codes[p["id"]]) if isinstance(codes, dict) else codes[0]
                assert verify_live_totp_code(entry["code"], CANONICAL_B32_SECRET, int(entry["remaining_seconds"]), now=now)

            # Launch 2 relocated profiles and verify real loopback proxy forwarding
            cap1 = launch_and_capture(s2, usb_v2 / "data", profiles[0]["id"])
            cap2 = launch_and_capture(s2, usb_v2 / "data", profiles[2]["id"])
            try:
                port1 = extract_bridge_port(cap1, usb_v2 / "data" / "db" / "manager.db", profiles[0]["id"])
                port2 = extract_bridge_port(cap2, usb_v2 / "data" / "db" / "manager.db", profiles[2]["id"])
                assert port1 != port2
                st1, b1 = probe_http_through_proxy("127.0.0.1", port1, f"{mock_echo.base_url}/usb-reloc-1")
                st2, b2 = probe_http_through_proxy("127.0.0.1", port2, f"{mock_echo.base_url}/usb-reloc-2")
                assert st1 == 200 and json.loads(b1)["path"] == "/usb-reloc-1"
                assert st2 == 200 and json.loads(b2)["path"] == "/usb-reloc-2"
            finally:
                s2.call("shutdown_all_running_profiles")

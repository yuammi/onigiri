"""Tier 4 Scenario T4-09: High-Scale Local Profile Farm (60 Profiles, 20 Proxies, 5 Concurrent Launches, Zero Limits).

Features: F002, F006, F007, F013, F014, F016, F020, F021, F023, F030, F036.
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from fixtures.rfc6238_vectors import CANONICAL_B32_SECRET
from harness.cli_client import CfmCliClient
from harness.fs_sqlite import inspect_manager_db, query_manager_db
from harness.scenarios import (
    extract_bridge_port,
    launch_and_capture,
    pid_is_alive,
    seed_active_kernel,
    seed_proxy,
    wait_until,
)
from mocks.geoip_server import MockGeoIpServer
from mocks.http_proxy import MockHttpProxy

pytestmark = [pytest.mark.tier4, pytest.mark.slow]


def test_t4_09_high_scale_local_profile_farm_no_limits(
    cfm_cli: CfmCliClient, isolated_data_root: Path, mock_http_proxy: MockHttpProxy, mock_geoip: MockGeoIpServer, tmp_path: Path
) -> None:
    """T4-09: 60 profiles x 6 groups x 10 tags x 20 proxies x 60 2FA accounts, fast WAL queries, 5 concurrent proxied launches, online backup while running, clean shutdown_all."""
    with cfm_cli.session(env={"CFM_GEOIP_ENDPOINTS": mock_geoip.url("/geoip")}, timeout=60.0) as sess:
        seed_active_kernel(sess, tmp_path)
        groups = [sess.call("upsert_group", {"name": f"FarmGrp-{i}", "sort_order": i}) for i in range(6)]
        tags = [sess.call("upsert_tag", {"name": f"FarmTag-{i}"}) for i in range(10)]
        proxies = [
            seed_proxy(
                sess,
                name=f"FarmPx-{i:02d}",
                protocol="http",
                host=mock_http_proxy.host,
                port=mock_http_proxy.port,
                username=mock_http_proxy.username,
                password=mock_http_proxy.password,
            )
            for i in range(20)
        ]

        profiles = []
        for i in range(60):
            p = sess.call(
                "create_profile",
                {
                    "name": f"FarmProfile-{i:02d}",
                    "group_id": groups[i % 6]["id"],
                    "tag_ids": [tags[i % 10]["id"]],
                    "proxy_id": proxies[i % 20]["id"],
                },
            )["profile"]
            sess.call(
                "upsert_profile_account",
                {"profile_id": p["id"], "service_label": "Google", "username_or_email": f"farm{i:02d}@ops.test", "totp_secret": CANONICAL_B32_SECRET},
            )
            profiles.append(p)

        # Verify fast WAL query & combined filtering
        t0 = time.monotonic()
        all_p = sess.call("list_profiles", {"filter": {}})
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        assert len(all_p) == 60
        assert elapsed_ms < 500.0, f"list_profiles(60) took {elapsed_ms:.1f}ms (> 500ms)"

        filtered = sess.call("list_profiles", {"filter": {"group_id": groups[0]["id"], "tag_id": tags[0]["id"]}})
        assert len(filtered) == 2  # indices 0 and 30 (lcm(6,10)=30)

        # Batch check all 20 proxies
        sess.poll_events()
        sess.call("check_all_proxies", timeout=45.0)
        prog_evs = [e for e in sess.poll_events() if (e.get("event") or e.get("name")) == "onigiri://proxy-check-progress"]
        assert len(prog_evs) >= 20

        # Launch 5 proxied profiles concurrently
        five = profiles[:5]
        caps = [launch_and_capture(sess, isolated_data_root, p["id"]) for p in five]
        try:
            pids = [int(c["pid"]) for c in caps]
            ports = [
                extract_bridge_port(c, isolated_data_root / "db" / "manager.db", p["id"])
                for c, p in zip(caps, five, strict=True)
            ]
            assert len(set(pids)) == 5 and len(set(ports)) == 5
            assert len(sess.call("get_running_profile_ids")) == 5
            assert query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT COUNT(*) FROM profile_leases")[0][0] == 5

            # Online backup while 5 profiles actively running!
            sess.call("create_db_backup_now")
            newest_bk = sorted((isolated_data_root / "db" / "backups").glob("manager-*.db"))[-1]
            assert inspect_manager_db(newest_bk).integrity_check == "ok"
        finally:
            sess.call("shutdown_all_running_profiles")

        assert sess.call("get_running_profile_ids") == []
        assert query_manager_db(isolated_data_root / "db" / "manager.db", "SELECT COUNT(*) FROM profile_leases")[0][0] == 0
        assert wait_until(lambda: all(not pid_is_alive(pid) for pid in pids), timeout=6.0, msg="5 farm PIDs exited")

"""Recovery has its own restricted IPC handler, independent of the CLI and normal startup."""

import pytest
from playwright.sync_api import expect


@pytest.mark.tier1
@pytest.mark.ui
def test_recovery_isolated_preview_and_confirmation(vite_server_factory, ui_session_factory):
    vite = vite_server_factory()
    vite.start()
    ui = ui_session_factory(locale="zh-CN")
    page = ui.page
    primary = "manager-20261212-073300.db"
    safety = "8e4a787b-607b-493f-8f1b-a302bf2b5d34"
    restores = []

    def backup(name):
        return {"file_name": name, "created_at": 1797060780000, "size_bytes": 206848}

    def handler(cmd, args):
        if cmd == "recovery_catalog":
            data = {"rolling": [backup(primary)], "safety": [backup(safety)], "safety_dir": "db/recovery"}
        elif cmd == "recovery_preview":
            data = {
                "current": None,
                "backup": {"version": 4, "profiles": 13, "proxies": 2, "groups": 1},
                "token": "digest-" + args["name"],
            }
        elif cmd == "recovery_restore":
            restores.append(args)
            data = "db/recovery/new"
        elif cmd.startswith("plugin:"):
            data = None
        else:
            raise AssertionError(f"Unexpected recovery command {cmd}")
        return {"ok": True, "data": data}

    ui.attach_mock_ipc(handler)
    page.set_viewport_size({"width": 760, "height": 540})
    ui.goto(vite.base_url + "/index.html?recovery=startup")
    expect(page.get_by_text("主数据库无法打开", exact=False)).to_be_visible()
    confirm = page.get_by_role("button", name="确认恢复")
    expect(confirm).to_be_disabled()
    expect(confirm).to_be_in_viewport(ratio=1)
    page.get_by_role("checkbox").check()
    page.get_by_role("tab", name="安全副本").click()
    expect(page.get_by_text(safety)).to_be_visible()
    expect(confirm).to_be_disabled()
    page.get_by_role("checkbox").check()
    confirm.click()
    expect(page.get_by_text("数据库已恢复并通过复检")).to_be_visible()
    assert restores == [{"name": safety, "token": "digest-" + safety}]
    assert all(call["cmd"].startswith(("plugin:", "recovery_")) for call in ui.ipc_calls)

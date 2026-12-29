"""Exercise first use and the CSS zoom fallback through the CLI and desktop renderer."""

import re
from pathlib import Path

import pytest
from playwright.sync_api import Locator, expect


def assert_aligned_controls(surface: Locator):
    # Compare actual control edges. Ignore embedded icons, hidden fields and wrapped rows.
    mismatches = surface.evaluate(
        """root => {
            const rows = new Set(root.querySelectorAll('[data-dialog-footer]'));
            root.querySelectorAll('input.cfm-field').forEach(el => rows.add(el.parentElement));
            const errors = [];
            for (const row of rows) {
                const controls = row.querySelectorAll(':scope > :is(button.cfm-press, input.cfm-field)');
                let prev;
                for (const control of controls) {
                    const box = control.getBoundingClientRect();
                    if (!box.height || getComputedStyle(control).position === 'absolute') continue;
                    if (prev && box.top < prev.bottom && box.bottom > prev.top &&
                        (Math.abs(box.top - prev.top) > 1 || Math.abs(box.bottom - prev.bottom) > 1)) {
                        errors.push([control.dataset.testid || control.tagName, prev.height, box.height]);
                    }
                    prev = box;
                }
            }
            return errors;
        }"""
    )
    assert not mismatches, mismatches


def assert_surface_layout(surface: Locator):
    # Wait for the opening transform before sampling individual control positions.
    surface.evaluate("el => Promise.all(el.getAnimations().map(animation => animation.finished))")
    # Include inherited settings rows and Tailwind's divide-y children. Allow full
    # outlines on controls and cards. A one-pixel border can be fractional at zoom.
    rules = surface.evaluate(
        """root => [...root.querySelectorAll('*')].filter(el => {
            const rect = el.getBoundingClientRect();
            if (rect.width < 64 || !rect.height) return false;
            const style = getComputedStyle(el);
            return (parseFloat(style.borderTopWidth) > 0) !==
                   (parseFloat(style.borderBottomWidth) > 0);
        }).map(el => el.tagName + ' ' + el.className)"""
    )
    assert not rules, rules
    assert_aligned_controls(surface)


@pytest.mark.tier1
@pytest.mark.ui
def test_quick_create_and_profile_editor_fit_at_default_zoom(
    vite_server_factory, ui_session_factory, cfm_session
):
    vite = vite_server_factory()
    vite.start()
    ui = ui_session_factory(locale="zh-CN", cfm_session=cfm_session)
    page = ui.page
    page.set_viewport_size({"width": 760, "height": 540})
    ui.goto(vite.base_url + "/")
    page.get_by_role("button", name="新建", exact=True).click()
    page.get_by_test_id("quick-create-name-input").fill("窄窗口测试")
    page.get_by_role("button", name="高级选项", exact=True).click()
    body = page.get_by_test_id("quick-create-scroll-body")
    expect(body).to_have_attribute("data-fade-bottom", "true")
    body.evaluate("el => el.scrollTop = el.scrollHeight")
    expect(body).to_have_attribute("data-fade-bottom", "false")
    expect(body).to_have_attribute("data-fade-top", "true")
    submit = page.get_by_test_id("quick-create-submit")
    expect(submit).to_be_in_viewport(ratio=1)
    submit.click()
    page.get_by_role("button", name="窄窗口测试", exact=True).click()
    drawer = page.get_by_test_id("profile-drawer")
    tabs = drawer.get_by_role("tab")
    expect(tabs).to_have_count(6)
    expect(drawer.get_by_role("textbox", name="配置名称")).to_have_value("窄窗口测试")
    for width, height in [(760, 540), (960, 640), (1280, 800)]:
        page.set_viewport_size({"width": width, "height": height})
        strip = drawer.get_by_role("tablist").first
        vertical = strip.evaluate("el => getComputedStyle(el).flexDirection === 'column'")
        expect(strip).to_have_attribute("aria-orientation", "vertical" if vertical else "horizontal")
        tabs.first.press("ArrowDown" if vertical else "ArrowRight")
        expect(tabs.nth(1)).to_have_attribute("aria-selected", "true")
        for tab in tabs.all():
            tab.click()
            expect(tab).to_have_attribute("aria-selected", "true")
            expect(drawer).to_be_in_viewport(ratio=1)
            assert_aligned_controls(drawer)
            expect(drawer.get_by_role("button", name="关闭", exact=True)).to_be_in_viewport(ratio=1)
            expect(drawer.get_by_role("button", name="保存全部", exact=True)).to_be_in_viewport(ratio=1)

    page.set_viewport_size({"width": 760, "height": 540})
    tabs.first.click()
    name = drawer.get_by_role("textbox", name="配置名称")
    name.fill("仍在编辑")
    close = drawer.get_by_role("button", name="关闭", exact=True)
    close.click()
    prompt = page.get_by_role("dialog", name="放弃", exact=True)
    expect(prompt).to_be_in_viewport(ratio=1)
    assert_surface_layout(prompt)
    expect(prompt.get_by_role("button")).to_have_count(2)
    cancel = prompt.get_by_role("button", name="取消", exact=True)
    discard = prompt.get_by_role("button", name="放弃", exact=True)
    expect(cancel).to_be_focused()
    title = prompt.get_by_role("heading").bounding_box()
    message = prompt.get_by_text("是否放弃未保存的修改？放弃后，这些修改将丢失。").bounding_box()
    assert title and message and title["x"] == pytest.approx(message["x"], abs=1)
    left, right = cancel.bounding_box(), discard.bounding_box()
    assert left and right and left["height"] >= 24
    for key in ("height", "y"):
        assert left[key] == pytest.approx(right[key], abs=0.5)
    cancel.click()
    expect(prompt).not_to_be_visible()
    expect(name).to_have_value("仍在编辑")
    close.click()
    # Wait for the nested focus scope to take over before sending a key.
    expect(cancel).to_be_focused()
    cancel.press("Escape")
    expect(prompt).not_to_be_visible()
    expect(name).to_have_value("仍在编辑")

    # Exercise the first focused frame, before the new Radix layer owns Escape.
    close.focus()
    page.evaluate(
        """() => document.addEventListener('focusin', ({target}) => {
            queueMicrotask(() => target.dispatchEvent(new KeyboardEvent('keydown', {
                key: 'Escape', bubbles: true, cancelable: true
            })));
        }, {once: true})"""
    )
    close.press("Enter")
    expect(prompt).not_to_be_visible()
    expect(name).to_have_value("仍在编辑")
    close.click()
    discard.click()
    expect(drawer).not_to_be_visible()
    ui.assert_clean()


@pytest.mark.tier1
@pytest.mark.ui
def test_browser_theme_picker_keeps_custom_color_across_create_edit_and_reset(
    vite_server_factory, ui_session_factory, cfm_session
):
    vite = vite_server_factory()
    vite.start()
    ui = ui_session_factory(locale="zh-CN", cfm_session=cfm_session)
    page = ui.page
    page.set_viewport_size({"width": 845, "height": 563})
    ui.goto(vite.base_url + "/")
    page.get_by_role("button", name="新建", exact=True).click()
    page.get_by_test_id("quick-create-name-input").fill("单独配色")
    page.get_by_test_id("quick-create-advanced-toggle").click()
    theme = page.get_by_role("group", name="浏览器主题色", exact=True)
    marker = page.get_by_role("group", name="标记颜色", exact=True)
    picker = theme.locator('input[type="color"]')
    default = theme.get_by_role("button", name="默认", exact=True)
    expect(default).to_have_attribute("aria-pressed", "true")
    marker.get_by_role("button", name="#3F8E7B").click()
    # Commit the same input event a native color dialog sends.
    picker.fill("#2b6a5c")
    expect(theme).to_contain_text("#2B6A5C")
    page.get_by_test_id("quick-create-submit").click()
    edit = page.get_by_role("button", name="单独配色", exact=True)
    edit.click()
    expect(theme).to_contain_text("#2B6A5C")
    expect(marker.get_by_role("button", name="#3F8E7B")).to_have_attribute("aria-pressed", "true")
    preset = theme.get_by_role("button", name="#7355A7")
    save = page.get_by_role("button", name="保存全部", exact=True)
    drawer = page.get_by_test_id("profile-drawer")
    preset.click()
    save.click()
    expect(drawer).not_to_be_visible()
    edit.click()
    expect(preset).to_have_attribute("aria-pressed", "true")
    default.click()
    save.click()
    expect(drawer).not_to_be_visible()
    edit.click()
    expect(default).to_have_attribute("aria-pressed", "true")
    expect(marker.get_by_role("button", name="#3F8E7B")).to_have_attribute("aria-pressed", "true")
    ui.assert_clean()


@pytest.mark.tier1
@pytest.mark.ui
def test_first_run_setup_and_backup_location(
    vite_server_factory, ui_session_factory, cfm_session, isolated_data_root
):
    vite = vite_server_factory()
    vite.start()
    ui = ui_session_factory(locale="zh-CN", cfm_session=cfm_session)
    page = ui.page
    page.set_viewport_size({"width": 760, "height": 540})
    ui.goto(vite.base_url + "/")

    def button(name):
        return page.get_by_role("button", name=name, exact=True)

    expect(button("安装或导入内核")).to_be_in_viewport(ratio=1)
    expect(button("导入配置 (.onp)")).to_have_count(1)
    expect(page.get_by_test_id("profiles-toolbar")).not_to_be_visible()
    expect(page.locator("[data-global-search]")).not_to_be_visible()
    expect(button("添加分组")).to_be_in_viewport(ratio=1)
    button("新建").click()
    page.get_by_test_id("quick-create-name-input").fill("校对")
    footer = page.get_by_test_id("quick-create-footer")
    stepper = footer.get_by_role("group", name="创建数量")
    submit = footer.get_by_test_id("quick-create-submit")
    advanced = footer.get_by_test_id("quick-create-advanced-toggle")
    count = footer.get_by_test_id("quick-create-batch-count")

    def check_footer():
        controls = [advanced, button("取消"), stepper, submit]
        boxes = [control.bounding_box() for control in controls]
        assert all(boxes)
        for box in boxes:
            assert box["height"] == pytest.approx(boxes[2]["height"], abs=0.5)
            assert box["y"] == pytest.approx(boxes[2]["y"], abs=0.5)
        assert boxes[3]["width"] == pytest.approx(boxes[2]["width"], abs=0.5)
        for left, right in zip(boxes[:-1], boxes[1:], strict=True):
            assert left["x"] + left["width"] < right["x"]
        bounds = footer.bounding_box()
        assert bounds and boxes[0]["x"] >= bounds["x"]
        assert boxes[-1]["x"] + boxes[-1]["width"] <= bounds["x"] + bounds["width"]

    expect(submit).to_be_in_viewport(ratio=1)
    assert_surface_layout(page.get_by_test_id("quick-create-profile-modal"))
    check_footer()
    for name in ["增加创建数量", "减少创建数量"]:
        target = button(name)
        expect(target).to_be_in_viewport(ratio=1)
        bounds = target.bounding_box()
        assert bounds and min(bounds["width"], bounds["height"]) >= 36
        target.click()
        check_footer()
    expect(count).to_have_value("1")
    count.fill("50")
    expect(submit).to_have_text("新建 50 个")
    check_footer()
    count.fill("1")
    submit.click()
    install = page.locator('[data-testid^="install-kernel-"]')
    expect(install).to_be_in_viewport(ratio=1)
    card = page.get_by_role("article")
    expect(card.get_by_role("button", name="操作")).to_have_css("opacity", "1")
    # The pointer can be over the newly created card as its hover lift starts.
    # Read both controls in one frame so the parent's motion cancels out.
    left, right = card.evaluate("""card => [
        card.querySelector('[data-testid^="proxy-capsule-"]').getBoundingClientRect().toJSON(),
        card.querySelector('[data-testid^="install-kernel-"]').getBoundingClientRect().toJSON()
    ]""")
    assert left and right and left["height"] >= 32
    for key in ("height", "y"):
        assert left[key] == pytest.approx(right[key], abs=0.5)
    install.click()
    dialog = page.get_by_test_id("missing-kernel-dialog")
    expect(dialog).to_contain_text("校对")
    expect(dialog).to_contain_text("Camoucat")
    assert_surface_layout(dialog)
    assert not any(
        call["cmd"] in {"launch_profile", "fetch_remote_kernels", "download_kernel"}
        for call in ui.ipc_calls
    )
    page.keyboard.press("Escape")
    button("设置").click()
    assert_surface_layout(page.get_by_test_id("settings-section-general"))
    button("数据库备份").click()
    expect(button("打开备份目录")).to_have_count(0)
    page.get_by_test_id("settings-backup-now-btn").click()
    button("打开备份目录").click()
    expect(button("打开备份目录")).to_be_enabled()
    assert ui.opener_calls[-1]["cmd"] == "plugin:opener|reveal_item_in_dir"
    snapshot = Path(ui.opener_calls[-1]["args"]["paths"][0])
    assert snapshot.parent == isolated_data_root / "db" / "backups"
    assert snapshot.is_file() and snapshot.stat().st_size > 0
    expect(page.get_by_text(snapshot.name, exact=True)).to_be_visible()
    assert_surface_layout(page.get_by_test_id("settings-section-backups"))
    ui.assert_clean()


@pytest.mark.tier1
@pytest.mark.ui
def test_profile_groups_and_dark_selection_at_default_zoom(
    vite_server_factory, ui_session_factory, cfm_session
):
    groups = [
        cfm_session.call("upsert_group", {"name": name, "sort_order": i})
        for i, name in enumerate(["日常阅读", "设计团队", "产品研发"])
    ]
    tag = cfm_session.call("upsert_tag", {"name": "协作"})
    for group in groups:
        cfm_session.call(
            "create_profile",
            {"name": group["name"], "group_id": group["id"], "tag_ids": [tag["id"]]},
        )
    vite = vite_server_factory()
    vite.start()
    ui = ui_session_factory(locale="zh-CN", cfm_session=cfm_session)
    page = ui.page
    page.emulate_media(color_scheme="dark")
    page.set_viewport_size({"width": 760, "height": 540})
    ui.goto(vite.base_url + "/")
    menu = page.get_by_test_id("profiles-group-menu")
    menu.click()
    page.get_by_role("menuitem").filter(has_text="设计团队").click()
    cards = page.get_by_role("article")
    expect(cards).to_have_count(1)
    active = page.get_by_test_id("group-tab-" + groups[1]["id"])
    expect(active).to_be_visible()
    expect(active).to_have_attribute("aria-pressed", "true")

    engine = page.get_by_test_id("profiles-engine-filter")
    engine.click()
    choices = page.get_by_role("listbox")
    expect(choices).to_be_in_viewport(ratio=1)
    trigger, popup = engine.bounding_box(), choices.bounding_box()
    assert trigger and popup
    center = trigger["x"] + trigger["width"] / 2
    assert popup["x"] <= center <= popup["x"] + popup["width"]
    page.keyboard.press("Escape")
    expect(choices).not_to_be_visible()

    # Folding the group rail must leave keyboard focus, filtering and card colour intact.
    toggle = page.get_by_test_id("profiles-group-toggle")
    toggle.press("Space")
    expect(toggle).to_be_focused()
    expect(toggle).to_have_attribute("aria-expanded", "false")
    expect(active).to_have_accessible_name(re.compile("设计团队"))
    expect(active).to_have_attribute("aria-pressed", "true")
    expect(cards).to_have_count(1)
    expect(cards.first.locator('[data-avatar-kind="onigiri"]')).to_be_visible()
    assert cards.first.evaluate("""card => {
        const style = getComputedStyle(card);
        return style.getPropertyValue('--profile-glaze').trim().startsWith('#') &&
               style.backgroundImage.includes('radial-gradient');
    }""")
    page.reload()
    expect(toggle).to_have_attribute("aria-expanded", "false")
    toggle.press("Enter")
    expect(toggle).to_have_attribute("aria-expanded", "true")

    page.set_viewport_size({"width": 1240, "height": 800})
    expect(menu).not_to_be_visible()
    expect(page.get_by_test_id("group-tab-" + groups[2]["id"])).to_be_visible()
    page.get_by_test_id("group-tab-all").click()
    expect(cards).to_have_count(3)
    cards.first.get_by_role("checkbox").check()
    dock = page.get_by_test_id("profiles-floating-dock")
    expect(dock).to_be_in_viewport(ratio=1)
    expect(cards.first).to_have_css("outline-style", "solid")
    expect(cards.last).to_have_css("outline-style", "none")
    page.set_viewport_size({"width": 760, "height": 540})
    # The scrollable area must end above the dock, even if the actions wrap.
    viewport = cards.last.locator("xpath=ancestor::*[@data-fade-bottom][1]")
    bounds, actions = viewport.bounding_box(), dock.bounding_box()
    assert bounds and actions and bounds["y"] + bounds["height"] <= actions["y"]
    page.keyboard.press("Escape")
    expect(dock).not_to_be_visible()
    page.get_by_test_id("profiles-layout-list").click()
    page.mouse.move(0, 0)
    menu_button = page.locator('[data-testid^="profile-menu-btn-"]').first
    expect(menu_button).to_have_css("opacity", "1")
    expect(menu_button).to_be_in_viewport(ratio=1)
    ui.assert_clean()


@pytest.mark.tier1
@pytest.mark.ui
def test_profile_list_shares_window_canvas_and_keeps_selection(
    vite_server_factory, ui_session_factory, cfm_session
):
    cfm_session.call("create_profile", {"name": "校对"})
    vite = vite_server_factory()
    vite.start()
    ui = ui_session_factory(locale="zh-CN", cfm_session=cfm_session)
    page = ui.page
    page.set_viewport_size({"width": 872, "height": 720})
    ui.goto(vite.base_url + "/")
    page.get_by_test_id("profiles-layout-list").click()
    view = page.get_by_test_id("profiles-view")
    expect(view.get_by_role("heading", name="浏览器配置", exact=True)).to_be_visible()
    bar = page.get_by_test_id("window-titlebar")
    footer = page.get_by_role("contentinfo")
    row = view.locator("tr[data-table-row]")
    expect(row).to_be_visible()
    for scheme, width in [("light", 872), ("dark", 1240)]:
        page.emulate_media(color_scheme=scheme)
        page.set_viewport_size({"width": width, "height": 720})
        expect(page.locator("html")).to_have_attribute("data-theme", scheme)
        background = view.evaluate("el => getComputedStyle(el).backgroundColor")
        for part in (bar, view, footer):
            expect(part).to_have_css("background-color", background)
            bounds = part.bounding_box()
            assert bounds and bounds["x"] == pytest.approx(0, abs=1)
            assert bounds["width"] == pytest.approx(width, abs=1)
        nav = page.get_by_test_id("studio-nav-capsule").bounding_box()
        assert nav and nav["x"] + nav["width"] / 2 == pytest.approx(width / 2, abs=1)

    def row_color():
        return row.locator("td").first.evaluate(
            """async el => {
                await Promise.all(el.getAnimations().map(a => a.finished));
                return getComputedStyle(el).backgroundColor;
            }"""
        )

    page.mouse.move(0, 0)
    idle = row_color()
    row.hover()
    hovered = row_color()
    assert hovered != idle
    # Click the padding outside the native checkbox, then move focus away.
    target = row.get_by_role("checkbox").locator("..")
    hit = target.bounding_box()
    assert hit and min(hit["width"], hit["height"]) >= 24
    target.click(position={"x": 2, "y": 2})
    expect(row.get_by_role("checkbox")).to_be_checked()
    page.mouse.move(0, 0)
    page.get_by_test_id("profiles-layout-list").focus()
    assert row_color() not in (idle, hovered)
    more = row.locator('[data-testid^="profile-menu-btn-"]').bounding_box()
    install = row.locator('[data-testid^="install-kernel-"]').bounding_box()
    assert more and install and more["height"] >= 24
    for key in ("height", "y"):
        assert more[key] == pytest.approx(install[key], abs=0.5)
    ui.assert_clean()


@pytest.mark.tier1
@pytest.mark.ui
def test_checked_proxy_picker_keeps_choices_visible(
    vite_server_factory, ui_session_factory, cfm_session
):
    def add_proxy(name, port):
        return cfm_session.call(
            "upsert_proxy",
            {"name": name, "host": "192.0.2.10", "port": port, "protocol": "https"},
        )

    proxy = add_proxy("家宽", 8000)
    cfm_session.call("create_profile", {"name": "校对", "proxy_id": proxy["id"]})

    # Supply a previous check result without contacting a real proxy.
    def handler(cmd, args):
        data = cfm_session.call(cmd, args)
        if cmd == "list_proxies":
            for node in data:
                node.update(
                    last_exit_ip="192.0.2.44", last_latency_ms=3778, last_city="Taipei",
                    last_country="TW", last_timezone="Asia/Taipei", health_status="warn",
                )
        return {"ok": True, "data": data}

    vite = vite_server_factory()
    vite.start()
    ui = ui_session_factory(locale="zh-CN")
    ui.attach_mock_ipc(handler)
    page = ui.page
    page.set_viewport_size({"width": 845, "height": 563})
    ui.goto(vite.base_url + "/")
    trigger = page.locator("button[data-testid^=proxy-capsule-]")
    picker = page.get_by_test_id("proxy-capsule-popover")
    options = page.get_by_test_id("proxy-capsule-options")
    page.get_by_test_id("profiles-layout-grid").click()
    trigger.click()
    expect(picker.get_by_text("Asia/Taipei")).to_be_in_viewport(ratio=1)
    expect(options.get_by_role("button")).to_have_count(2)
    expect(options).to_have_attribute("data-fade-bottom", "false")
    assert options.evaluate("el => el.scrollHeight <= el.clientHeight + 1")
    page.keyboard.press("Escape")
    expect(picker).not_to_be_visible()

    for i in range(10):
        add_proxy(f"工作网络 {i}", 8001 + i)
    page.reload()
    for layout in ("grid", "list"):
        page.get_by_test_id("profiles-layout-" + layout).click()
        trigger.click()
        expect(picker).to_be_in_viewport(ratio=1)
        expect(options).to_have_attribute("data-fade-bottom", "true")
        expect(options.get_by_role("button").nth(3)).to_be_in_viewport(ratio=1)
        options.evaluate("el => el.scrollTop = el.scrollHeight")
        expect(options).to_have_attribute("data-fade-bottom", "false")
        search = picker.get_by_role("textbox", name="切换代理")
        # The popover is still in its entrance animation (a ~1px slide) right after it is in the viewport.
        picker.evaluate("el => Promise.all(el.getAnimations({ subtree: true }).map(a => a.finished))")
        y = search.bounding_box()["y"]
        search.fill("工作网络 5")
        expect(options.get_by_role("button")).to_have_count(1)
        expect(options).to_have_attribute("data-fade-top", "false")
        expect(options.get_by_role("button")).to_be_in_viewport(ratio=1)
        assert search.bounding_box()["y"] == pytest.approx(y, abs=1)
        if layout == "grid":
            page.keyboard.press("Escape")
        else:
            options.get_by_role("button").click()
        expect(picker).not_to_be_visible()
    expect(trigger).to_contain_text("工作网络 5")
    ui.assert_clean()


@pytest.mark.tier1
@pytest.mark.ui
def test_empty_extensions_keeps_import_actions_above_status_bar(
    vite_server_factory, ui_session_factory, cfm_session
):
    vite = vite_server_factory()
    vite.start()
    ui = ui_session_factory(locale="zh-CN", cfm_session=cfm_session)
    page = ui.page
    page.set_viewport_size({"width": 845, "height": 563})
    ui.goto(vite.base_url + "/")
    page.locator("button[data-nav=extensions]").click()
    view = page.get_by_test_id("extensions-view")
    scroll = view.locator(".cfm-scroll-fade")
    expect(view.get_by_text("暂未导入自定义扩展")).to_be_visible()
    for width, height in [(845, 563), (760, 540), (760, 460)]:
        page.set_viewport_size({"width": width, "height": height})
        expect(scroll).to_have_attribute("data-fade-bottom", "false")
        assert scroll.evaluate("el => el.scrollHeight <= el.clientHeight + 1")
        for name in ("导入 .xpi", "导入 Chromium"):
            button = view.get_by_role("button", name=name, exact=True).last
            expect(button).to_be_in_viewport(ratio=1)
            bounds = button.bounding_box()
            assert bounds["y"] + bounds["height"] < page.get_by_role("contentinfo").bounding_box()["y"]

    # At low height, switching filters changes content without resizing the viewport.
    page.set_viewport_size({"width": 760, "height": 390})
    expect(scroll).to_have_attribute("data-fade-bottom", "true")
    assert scroll.evaluate("el => parseFloat(getComputedStyle(el).getPropertyValue('--scroll-fade-size'))") <= 10
    page.get_by_test_id("extensions-filter-chromium").click()
    expect(scroll).to_have_attribute("data-fade-bottom", "false")
    page.get_by_test_id("extensions-filter-all").click()
    expect(scroll).to_have_attribute("data-fade-bottom", "true")
    scroll.evaluate("el => el.scrollTop = el.scrollHeight")
    expect(scroll).to_have_attribute("data-fade-bottom", "false")
    ui.assert_clean()


@pytest.mark.tier1
@pytest.mark.ui
@pytest.mark.parametrize("scale,width,height", [(1.1, 845, 563), (1.5, 960, 640)])
def test_extension_import_layout_and_picker_at_zoom(
    vite_server_factory, ui_session_factory, cfm_session, scale, width, height
):
    vite = vite_server_factory()
    vite.start()
    ui = ui_session_factory(locale="zh-CN", cfm_session=cfm_session)
    page = ui.page
    page.add_init_script(f"localStorage.setItem('cfm-ui-scale', '{scale}')")
    page.set_viewport_size({"width": width, "height": height})
    ui.goto(vite.base_url + "/")
    page.locator("button[data-nav=extensions]").click()
    page.get_by_test_id("extensions-manual-path-btn").click()
    dialog = page.get_by_role("dialog", name="导入扩展")
    expect(dialog).to_be_in_viewport(ratio=1)
    assert_surface_layout(dialog)
    row = dialog.locator("[data-path-input]")
    field = row.get_by_role("textbox")
    browse = row.get_by_role("button")
    expect(browse).to_have_count(1)
    original = [field.bounding_box(), browse.bounding_box()]
    shell = dialog.bounding_box()
    assert original[0]["height"] >= 24 * scale
    field.fill("sample.xpi")
    dialog.get_by_role("radio", name="Firefox").press("ArrowRight")
    expect(dialog.get_by_role("radio", name="Chromium")).to_be_checked()
    assert dialog.bounding_box() == shell
    expect(field).to_have_value("")
    expect(dialog.get_by_role("button", name="导入", exact=True)).to_be_disabled()
    expect(browse).to_have_count(1)
    for before, control in zip(original, [field, browse], strict=True):
        assert control.bounding_box() == pytest.approx(before, abs=1)
    browse.click()
    menu = page.get_by_role("menu")
    expect(menu).to_be_in_viewport(ratio=1)
    expect(menu.get_by_role("menuitem")).to_have_count(2)
    menu.evaluate("el => Promise.all(el.getAnimations().map(a => a.finished))")
    picker, anchor = menu.bounding_box(), original[1]
    assert abs(picker["x"] + picker["width"] - anchor["x"] - anchor["width"]) < 2
    assert 0 <= picker["y"] - anchor["y"] - anchor["height"] <= 8
    page.keyboard.press("Escape")
    expect(browse).to_be_focused()
    dialog.get_by_role("radio", name="Firefox").click()
    expect(field).to_have_value("sample.xpi")
    page.keyboard.press("Escape")
    expect(dialog).not_to_be_visible()
    page.get_by_test_id("extensions-filter-chromium").click()
    page.get_by_test_id("extensions-manual-path-btn").click()
    expect(dialog.get_by_role("radio", name="Chromium")).to_be_checked()
    expect(field).to_have_value("")
    dialog.get_by_role("radio", name="Firefox").click()
    expect(field).to_have_value("")
    ui.assert_clean()


@pytest.mark.tier1
@pytest.mark.ui
def test_toolbar_search_keeps_focus_and_respects_composition(
    vite_server_factory, ui_session_factory, cfm_session
):
    cfm_session.call("create_profile", {"name": "搜索测试"})
    vite = vite_server_factory()
    vite.start()
    ui = ui_session_factory(locale="zh-CN", cfm_session=cfm_session)
    page = ui.page
    page.set_viewport_size({"width": 845, "height": 563})
    ui.goto(vite.base_url + "/")
    page.get_by_test_id("profiles-search-help-btn").click()
    help_menu = page.get_by_test_id("profiles-search-help-popover")
    expect(help_menu).to_be_in_viewport(ratio=1)
    help_menu.get_by_role("button").first.click()
    expect(page.locator('[data-global-search="profiles"]')).to_be_focused()
    for surface in ("profiles", "proxies", "settings"):
        if surface == "proxies":
            page.locator("button[data-nav=proxies]").click()
        elif surface == "settings":
            page.get_by_test_id("titlebar-settings-btn").click()
        search = page.locator(f'[data-global-search="{surface}"]')
        search.fill("输入中")
        search.dispatch_event("keydown", {"key": "Escape", "isComposing": True})
        expect(search).to_have_value("输入中")
        search.locator("..").get_by_role("button", name="清空", exact=True).click()
        expect(search).to_have_value("")
        expect(search).to_be_focused()
        search.fill("再次输入")
        search.press("Escape")
        expect(search).to_have_value("")
    ui.assert_clean()


@pytest.mark.tier1
@pytest.mark.ui
def test_profile_display_menu_reports_only_current_fields(
    vite_server_factory, ui_session_factory, cfm_session
):
    cfm_session.call("create_profile", {"name": "校对"})
    vite = vite_server_factory()
    vite.start()
    ui = ui_session_factory(locale="zh-CN", cfm_session=cfm_session)
    page = ui.page
    page.set_viewport_size({"width": 760, "height": 540})
    ui.goto(vite.base_url + "/")
    page.get_by_test_id("profiles-layout-grid").click()
    display = page.get_by_test_id("profiles-display-btn")
    menu = page.get_by_role("dialog", name="显示设置")
    show_all = page.get_by_test_id("profiles-cols-reset-btn")
    tags = page.get_by_test_id("profiles-col-toggle-tags")
    display.click()
    expect(menu).to_be_in_viewport(ratio=1)
    comfortable = menu.get_by_role("radio", name="舒适")
    comfortable.press("ArrowRight")
    expect(menu.get_by_role("radio", name="紧凑")).to_be_checked()
    tags.uncheck()
    expect(menu.get_by_role("group", name="卡片信息", exact=True)).to_be_visible()
    expect(menu).not_to_contain_text(re.compile(r"\d+\s*/\s*\d+"))
    expect(show_all).to_be_in_viewport(ratio=1)
    page.keyboard.press("Escape")
    expect(display).to_be_focused()
    expect(display).to_have_attribute("aria-description", "紧凑 · 已隐藏标签")

    page.get_by_test_id("profiles-layout-list").click()
    display.click()
    expect(menu).to_be_in_viewport(ratio=1)
    expect(menu.get_by_role("group", name="显示列", exact=True)).to_be_visible()
    expect(menu).not_to_contain_text(re.compile(r"\d+\s*/\s*\d+"))
    expect(menu.get_by_role("radio", name="紧凑")).to_be_focused()
    expect(show_all).not_to_be_visible()
    notes = page.get_by_test_id("profiles-col-toggle-notes")
    notes.uncheck()
    show_all.click()
    expect(notes).to_be_checked()
    expect(notes).to_be_focused()
    page.keyboard.press("Escape")
    page.get_by_test_id("profiles-layout-grid").click()
    display.click()
    expect(tags).not_to_be_checked()
    show_all.click()
    expect(tags).to_be_checked()
    expect(tags).to_be_focused()
    page.keyboard.press("Escape")
    page.get_by_test_id("profiles-views-btn").click()
    expect(page.get_by_role("dialog", name="已保存视图")).to_be_in_viewport(ratio=1)
    ui.assert_clean()


@pytest.mark.tier1
@pytest.mark.ui
def test_general_switches_stay_aligned_and_independent(
    vite_server_factory, ui_session_factory, cfm_session
):
    vite = vite_server_factory()
    vite.start()
    ui = ui_session_factory(locale="zh-CN", cfm_session=cfm_session)
    page = ui.page
    page.set_viewport_size({"width": 845, "height": 563})
    ui.goto(vite.base_url + "/")
    page.get_by_test_id("titlebar-settings-btn").click()
    remember = page.get_by_test_id("settings-window-remember-switch")
    updates = page.get_by_test_id("settings-firefox-ext-auto-updates-switch")
    updates.scroll_into_view_if_needed()
    expect(remember).to_be_checked()
    expect(updates).not_to_be_checked()
    assert remember.bounding_box()["x"] == pytest.approx(updates.bounding_box()["x"], abs=1)

    # A fast IPC response can undo a visual flash before the next assertion.
    # Record every disabled or checked transition, including transient ones.
    page.get_by_test_id("settings-section-general").evaluate(
        """el => {
            window.switchChanges = [];
            new MutationObserver(events => {
                for (const event of events) {
                    window.switchChanges.push([event.target.dataset.testid, event.attributeName]);
                }
            }).observe(el, {subtree: true, attributeFilter: ["disabled", "aria-checked"]});
        }"""
    )
    updates.click()
    expect(updates).to_be_checked()
    expect(updates).to_have_attribute("aria-busy", "false")
    expect(remember).to_have_css("opacity", "1")
    remember.click()
    expect(remember).not_to_be_checked()
    expect(remember).to_have_attribute("aria-busy", "false")
    expect(updates).to_have_css("opacity", "1")
    assert page.evaluate("window.switchChanges") == [
        ["settings-firefox-ext-auto-updates-switch", "aria-checked"],
        ["settings-window-remember-switch", "aria-checked"],
    ]
    ui.assert_clean()


@pytest.mark.tier1
@pytest.mark.ui
@pytest.mark.parametrize("engine,zoom", [("camoufox", 1.1), ("chromium", 1.5)])
def test_exit_choices_and_stable_tabbed_dialogs(
    vite_server_factory, ui_session_factory, cfm_session, engine, zoom
):
    vite = vite_server_factory()
    vite.start()
    ui = ui_session_factory(locale="zh-CN", cfm_session=cfm_session)
    page = ui.page
    page.add_init_script(f"localStorage.setItem('cfm-ui-scale', '{zoom}')")
    page.set_viewport_size({"width": 960, "height": 640})
    ui.goto(vite.base_url + "/")
    by_id = page.get_by_test_id

    def bounds(dialog):
        assert_surface_layout(dialog)
        expect(dialog).to_be_in_viewport(ratio=1)
        return dialog.bounding_box(), dialog.locator("[data-dialog-footer]:visible").bounding_box()

    page.get_by_role("button", name="新建", exact=True).click()
    by_id(f"quick-create-engine-{engine}").click()
    by_id("quick-create-name-input").fill("独立清理")
    by_id("quick-create-advanced-toggle").click()
    quick = by_id("quick-create-profile-modal")
    by_id("quick-create-tab-extensions").click()
    for kind in ("cookies", "cache", "history"):
        expect(by_id("clear-on-exit-" + kind)).to_have_attribute("aria-checked", "false")
    by_id("clear-on-exit-cache").click()
    before = bounds(quick)
    by_id("quick-create-tab-fingerprint").click()
    assert bounds(quick) == before
    by_id("quick-create-submit").click()

    edit = page.get_by_role("button", name="独立清理", exact=True)
    edit.click()
    drawer = by_id("profile-drawer")
    before = bounds(drawer)
    assert drawer.get_by_role("tablist").first.evaluate(
        "el => getComputedStyle(el).backgroundColor"
    ) == "rgba(0, 0, 0, 0)"
    # Observe the entire spring travel. At 150% CSS zoom applying viewport
    # pixels as local units used to send the pill outside the tab strip.
    strip = drawer.get_by_role("tablist").first
    strip.evaluate("""el => {
        window.pillExcursions = [];
        window.trackPill = true;
        function sample() {
            const pill = el.querySelector("[data-selection-pill]");
            if (pill) {
                const box = pill.getBoundingClientRect();
                const bounds = el.getBoundingClientRect();
                if (box.top < bounds.top - 2 || box.bottom > bounds.bottom + 2)
                    window.pillExcursions.push([box.top, box.bottom]);
            }
            if (window.trackPill) requestAnimationFrame(sample);
        }
        sample();
    }""")
    by_id("drawer-tab-extensions").click()
    expect(by_id("drawer-tab-extensions").locator("[data-selection-pill]")).to_have_count(1)
    assert bounds(drawer) == before
    expect(by_id("clear-on-exit-cache")).to_have_attribute("aria-checked", "true")
    by_id("clear-on-exit-history").click()
    assert page.evaluate("window.trackPill = false; window.pillExcursions") == []
    page.get_by_role("button", name="保存全部", exact=True).click()
    expect(drawer).not_to_be_visible()
    edit.click()
    by_id("drawer-tab-extensions").click()
    expect(by_id("clear-on-exit-history")).to_have_attribute("aria-checked", "true")
    expect(by_id("clear-on-exit-cookies")).to_have_attribute("aria-checked", "false")
    page.keyboard.press("Escape")
    expect(drawer).not_to_be_visible()

    page.locator('[data-testid^="profile-menu-btn-"]:visible').first.click()
    page.get_by_text("Cookie 管理", exact=True).click()
    cookie = by_id("cookie-modal")
    before = bounds(cookie)
    for tab in ("导出", "导入"):
        cookie.get_by_role("tab", name=tab, exact=True).click()
        assert bounds(cookie) == before
        expect(cookie.get_by_role("button", name=tab + " Cookie", exact=True)).to_be_in_viewport()
    ui.assert_clean()


@pytest.mark.tier1
@pytest.mark.ui
@pytest.mark.parametrize(
    "locale,scheme,zoom,width,height",
    [("zh-CN", "light", 1, 960, 640), ("en-US", "dark", 1.5, 960, 720)],
)
def test_shared_controls_and_responsive_choices(
    vite_server_factory, ui_session_factory, cfm_session, locale, scheme, zoom, width, height
):
    cfm_session.call("create_profile", {"name": "Layout review", "target_os": "windows"})
    vite = vite_server_factory()
    vite.start()
    ui = ui_session_factory(locale=locale, cfm_session=cfm_session)
    page = ui.page
    page.set_viewport_size({"width": width, "height": height})
    page.add_init_script(f"localStorage.setItem('cfm-ui-scale', '{zoom}')")
    page.emulate_media(color_scheme=scheme, reduced_motion="reduce")
    ui.goto(vite.base_url + "/")
    by_id = page.get_by_test_id

    def check_height(control, logical_px):
        expect(control).to_be_visible()
        assert control.bounding_box()["height"] == pytest.approx(logical_px * zoom, abs=1)

    for view, action in (
        ("profiles", "profiles-new-btn"),
        ("proxies", "proxies-add-btn"),
        ("extensions", "extensions-manual-path-btn"),
        ("trash", "trash-empty-btn"),
        ("settings", "settings-search-input"),
    ):
        if view != "profiles":
            page.locator(f"button[data-nav={view}]").click()
        header = by_id(view + "-view").locator("[data-page-header]")
        expect(header.get_by_role("heading", level=1)).to_be_visible()
        check_height(header.get_by_test_id(action), 36)
        assert header.evaluate("el => el.scrollWidth <= el.clientWidth + 1")
        if view in ("profiles", "proxies", "settings"):
            check_height(page.locator(f'[data-global-search="{view}"]'), 36)
        if view in ("profiles", "proxies"):
            mode = "list" if view == "profiles" else "table"
            switch = by_id(f"{view}-layout-{mode}")
            switch.press("Space")
            expect(switch).to_have_attribute("aria-pressed", "true")
            expect(by_id(f"{view}-layout-grid")).to_have_attribute("aria-pressed", "false")
        if view != "profiles":
            continue

        profile_name = page.get_by_role("button", name="Layout review", exact=True)
        expect(profile_name).to_be_in_viewport(ratio=1)
        assert profile_name.bounding_box()["width"] >= 76 * zoom
        profile_name.click()
        drawer = by_id("profile-drawer")
        expect(drawer).to_be_visible()
        check_height(drawer.locator("#profile-name-input"), 34)
        footer = by_id("profile-draft-save-bar")
        anchor = footer.bounding_box()
        by_id("drawer-tab-fingerprint").click()
        os = by_id("drawer-os-windows")
        os.press("Space")
        expect(os).to_be_checked()
        assert os.bounding_box()["width"] <= 116 * zoom
        tiles = by_id("device-preset-list").get_by_role("button")
        expect(tiles.first).to_be_visible()
        first, second = tiles.first.bounding_box(), tiles.nth(1).bounding_box()
        if zoom == 1:
            assert first["y"] == pytest.approx(second["y"], abs=1)
        assert first["height"] >= 72 * zoom
        os.press("ArrowRight")
        expect(by_id("drawer-os-macos")).to_be_checked()
        assert footer.bounding_box() == pytest.approx(anchor, abs=1)
        by_id("drawer-os-macos").press("ArrowLeft")
        expect(os).to_be_checked()
        drawer.get_by_role("tab").first.click()
        expect(footer).to_be_in_viewport(ratio=1)
        drawer.locator("#profile-name-input").fill("Layout saved")
        footer.locator("button[type=submit]").click()
        expect(drawer).not_to_be_visible()
        page.get_by_role("button", name="Layout saved", exact=True).click()
        expect(drawer.locator("#profile-name-input")).to_have_value("Layout saved")
        by_id("drawer-tab-fingerprint").click()
        expect(os).to_be_checked()
        page.keyboard.press("Escape")
        expect(drawer).not_to_be_visible()

    presets = by_id("settings-preset-switcher")
    previews = presets.locator("[data-palette-preview]")
    expect(previews.first).to_be_visible()
    for logical_width in (960, 620, 470):
        page.set_viewport_size({"width": int(logical_width * zoom), "height": height})
        expect(by_id("window-close-btn")).to_be_in_viewport(ratio=1)
        expect(by_id("studio-nav-capsule")).to_be_in_viewport(ratio=1)
        assert by_id("window-titlebar").evaluate("el => el.scrollWidth <= el.clientWidth + 1")
        metrics = previews.evaluate_all("""nodes => nodes.map(node => {
            const r = node.getBoundingClientRect();
            return [r.width / r.height, node.scrollHeight - node.clientHeight, r.y];
        })""")
        assert all(1.6 <= ratio <= 2.55 and overflow <= 1 for ratio, overflow, _ in metrics)
        columns = sum(abs(row[2] - metrics[0][2]) < 1 for row in metrics)
        assert columns == {960: 4, 620: 3, 470: 2}[logical_width]
    presets.get_by_role("radio").first.press("ArrowRight")
    expect(presets.get_by_role("radio").nth(1)).to_be_checked()
    expect(presets.get_by_role("radio").nth(1)).to_be_focused()
    ui.assert_clean()


@pytest.mark.tier1
@pytest.mark.ui
def test_narrow_settings_navigation_search_and_extensions(
    vite_server_factory, ui_session_factory, cfm_session
):
    vite = vite_server_factory()
    vite.start()
    ui = ui_session_factory(locale="en-US", cfm_session=cfm_session)
    page = ui.page
    page.emulate_media(color_scheme="dark", reduced_motion="reduce")
    page.set_viewport_size({"width": 760, "height": 540})
    ui.goto(vite.base_url + "/")
    page.get_by_test_id("titlebar-settings-btn").click()
    sections = page.locator('[data-testid^="settings-nav-"]')
    expect(sections).to_have_count(6)
    for width in (760, 1024):
        page.set_viewport_size({"width": width, "height": 540})
        nav = page.get_by_test_id("settings-view").get_by_role("navigation")
        assert nav.evaluate("el => el.scrollWidth <= el.clientWidth + 1")
        bounds = sections.evaluate_all("items => items.map(el => el.offsetLeft)")
        for section in ("backups", "general"):
            page.get_by_test_id("settings-nav-" + section).click()
            expect(page.get_by_test_id("settings-section-" + section)).to_be_visible()
            assert sections.evaluate_all("items => items.map(el => el.offsetLeft)") == bounds

    page.set_viewport_size({"width": 760, "height": 540})
    field = page.get_by_test_id("settings-search-input")
    field.fill("Z" * 100)
    result = page.get_by_test_id("settings-view").get_by_role("status")
    expect(result).to_be_visible()
    assert result.evaluate("el => el.scrollWidth <= el.clientWidth + 1")
    result.get_by_role("button", name="Clear search").click()
    expect(field).to_have_value("")
    expect(field).to_be_focused()
    page.locator("button[data-nav=extensions]").click()
    action = page.get_by_role("button", name="Import .xpi", exact=True).last
    expect(action).to_be_in_viewport(ratio=1)
    box = action.bounding_box()
    assert box["y"] + box["height"] < page.get_by_role("contentinfo").bounding_box()["y"]
    ui.assert_clean()


@pytest.mark.tier1
@pytest.mark.ui
def test_launch_failure_stays_with_profile_and_clears_on_retry(
    vite_server_factory, ui_session_factory, cfm_session, tmp_path
):
    from harness.scenarios import seed_active_kernel

    seed_active_kernel(cfm_session, tmp_path)
    name = "海外站点视觉回归测试 2026 / 02"
    profile = cfm_session.call("create_profile", {"name": name})["profile"]
    for i in range(3):
        cfm_session.call("create_profile", {"name": f"邻居 {i}"})
    attempts = []

    def handler(cmd, args):
        if cmd == "launch_profile":
            attempts.append(args["id"])
            if len(attempts) == 1:
                return {"ok": False, "error": {"code": "INTERNAL_ERROR", "params": {"detail": "test"}}}
            return {"ok": True, "data": {}}
        return {"ok": True, "data": cfm_session.call(cmd, args)}

    vite = vite_server_factory()
    vite.start()
    ui = ui_session_factory(locale="zh-CN")
    ui.attach_mock_ipc(handler)
    page = ui.page
    page.set_viewport_size({"width": 960, "height": 640})
    ui.goto(vite.base_url + "/")
    name_button = page.get_by_role("button", name=name, exact=True)
    expect(name_button).to_be_visible()
    suffix = name_button.locator(".cfm-distinct-name > span").last
    expect(suffix).to_have_attribute("data-part", re.compile("02$"))
    assert suffix.evaluate("el => el.scrollWidth <= el.clientWidth + 1")
    launch = page.get_by_test_id("launch-btn-" + profile["id"])

    def positions():
        return page.locator("article .cfm-launch").evaluate_all(
            "buttons => buttons.map(el => el.offsetTop + el.offsetParent.offsetTop)"
        )

    # Hold the result until the busy state has been inspected, even on slower CI workers.
    page.evaluate("""() => {
        const invoke = window.__cfm_e2e_invoke;
        window.__cfm_e2e_invoke = async (cmd, args) => {
            if (cmd === 'launch_profile') await new Promise(resolve => window.finishLaunch = resolve);
            return invoke(cmd, args);
        };
    }""")
    launch.hover()
    before = positions()
    launch.click()
    busy = page.get_by_test_id("launch-busy-" + profile["id"])
    expect(busy.locator(".cfm-spin-slow")).to_be_visible()
    expect(busy).to_have_text("启动")
    page.evaluate("finishLaunch()")
    issue = page.get_by_role("status").filter(has_text="启动失败")
    expect(issue).to_be_visible()
    assert positions() == before
    issue.click()
    details = page.get_by_test_id("launch-issue-details")
    expect(details).to_be_in_viewport(ratio=1)
    page.keyboard.press("Escape")
    expect(details).to_have_count(0)
    page.get_by_test_id("profiles-layout-list").click()
    expect(issue).to_be_visible()
    expect(launch).to_have_accessible_name("重试")
    launch.click()
    expect(busy).to_have_text("重试")
    expect(busy).to_have_attribute("aria-busy", "true")
    page.evaluate("finishLaunch()")
    expect(issue).to_have_count(0)
    expect(page.get_by_test_id("stop-btn-" + profile["id"])).to_be_visible()
    assert attempts == [profile["id"], profile["id"]]
    ui.assert_clean()


@pytest.mark.tier1
@pytest.mark.ui
def test_scaled_edge_menu_and_reduced_motion(
    vite_server_factory, ui_session_factory, cfm_session
):
    for i in range(5):
        cfm_session.call("create_profile", {"name": f"文档校对 {i}"})
    vite = vite_server_factory()
    vite.start()
    ui = ui_session_factory(locale="zh-CN", cfm_session=cfm_session)
    page = ui.page
    page.set_viewport_size({"width": 1040, "height": 660})
    page.add_init_script("localStorage.setItem('cfm-ui-scale', '1.25')")
    page.emulate_media(reduced_motion="reduce", color_scheme="dark")
    ui.goto(vite.base_url + "/")
    page.get_by_test_id("profiles-group-toggle").click()
    cards = page.get_by_role("article")
    expect(cards).to_have_count(5)
    assert not cards.evaluate_all("els => els.some(el => el.getAnimations().length)")
    last = cards.last
    last.scroll_into_view_if_needed()
    box = last.bounding_box()
    last.click(button="right", position={"x": box["width"] - 12, "y": box["height"] - 12})
    menu = page.get_by_role("menu").first
    expect(menu).to_be_in_viewport(ratio=1)
    assert_inside_workspace(page)
    # Simulate the release of the right button over an item after collision shifting.
    menu.get_by_text("复制配置 ID").dispatch_event("pointerup", {"button": 2, "pointerType": "mouse"})
    expect(menu).to_be_visible()
    page.set_viewport_size({"width": 966, "height": 560})
    expect(menu).to_be_in_viewport(ratio=1)
    assert_inside_workspace(page)
    menu.get_by_role("menuitem").last.scroll_into_view_if_needed()
    expect(menu.get_by_role("menuitem").last).to_be_in_viewport(ratio=1)
    page.keyboard.press("Escape")
    expect(menu).not_to_be_visible()
    trigger = page.get_by_test_id("profiles-engine-filter")
    trigger.click()
    expect(page.get_by_role("listbox")).to_be_in_viewport(ratio=1)
    page.keyboard.press("Escape")
    expect(trigger).to_be_focused()
    ui.assert_clean()


@pytest.mark.tier1
@pytest.mark.ui
def test_pin_motion_and_rapid_theme_choice(vite_server_factory, ui_session_factory, cfm_session):
    for i in range(5):
        cfm_session.call("create_profile", {"name": f"设计协作 {i}"})
    vite = vite_server_factory()
    vite.start()
    ui = ui_session_factory(locale="zh-CN", cfm_session=cfm_session)
    page = ui.page
    page.emulate_media(color_scheme="light", reduced_motion="no-preference")
    page.set_viewport_size({"width": 1120, "height": 752})
    ui.goto(vite.base_url + "/")
    cards = page.get_by_role("article")
    expect(cards).to_have_count(5)
    target = cards.last.get_attribute("data-profile-id")
    cards.last.click(button="right")
    page.evaluate("""() => {
        window.lifts = [];
        window.overlap = 0;
        function sample() {
            for (const el of document.querySelectorAll('article')) {
                if (el.getAnimations().some(a => a.effect.getKeyframes().some(k => k.zIndex === '3'))) {
                    lifts.push(el.dataset.profileId);
                }
            }
            if (!lifts.length) return requestAnimationFrame(sample);
            // Scrub the actual WAAPI timeline so dropped frames cannot hide a collision.
            const [target, ...others] = document.querySelectorAll("article");
            const animations = [target, ...others].flatMap(el => el.getAnimations())
                .filter(a => a.effect.getKeyframes().some(k => k.translate));
            for (let t = 0; t < 380; t += 10) {
                for (const a of animations) a.currentTime = t;
                const box = target.getBoundingClientRect();
                for (const el of others) {
                    if (+getComputedStyle(el).opacity < .1) continue;
                    const r = el.getBoundingClientRect();
                    const w = Math.max(0, Math.min(box.right, r.right) - Math.max(box.left, r.left));
                    const h = Math.max(0, Math.min(box.bottom, r.bottom) - Math.max(box.top, r.top));
                    overlap = Math.max(overlap, w * h / (r.width * r.height));
                }
            }
            for (const a of animations) a.finish();
        }
        requestAnimationFrame(sample);
    }""")
    page.get_by_role("menuitem").filter(has_text="置顶").first.click()
    expect(cards.first).to_have_attribute("data-profile-id", target)
    page.wait_for_function("() => lifts.length > 0")
    assert page.evaluate("() => lifts") == [target]
    assert page.evaluate("overlap") < 0.55
    page.get_by_test_id("titlebar-settings-btn").click()
    page.get_by_test_id("settings-theme-dark").wait_for()
    page.evaluate("""() => {
        window.changes = [];
        const root = document.documentElement;
        new MutationObserver(() => changes.push(root.dataset.theme))
            .observe(root, {attributes:true, attributeFilter:['data-theme']});
        for (const id of ['dark','light','dark']) {
            const control = document.querySelector('[data-testid=settings-theme-'+id+']');
            control.focus();
            control.click();
        }
    }""")
    page.wait_for_function("""() => document.documentElement.dataset.theme === 'dark'
        && !document.documentElement.hasAttribute('data-theme-reveal')""")
    expect(page.get_by_test_id("settings-theme-dark")).to_be_checked()
    assert "light" not in page.evaluate("() => changes")
    ui.assert_clean()


def assert_inside_workspace(page):
    page.wait_for_function("""() => {
        const menu = document.querySelector('[role=menu]')?.getBoundingClientRect();
        const area = document.querySelector('main').getBoundingClientRect();
        return menu && menu.top >= area.top && menu.bottom <= area.bottom;
    }""", timeout=2000)


@pytest.mark.tier1
@pytest.mark.ui
@pytest.mark.parametrize("action", ["scroll", "return", "focus", "fold"])
def test_profile_workspace_continuity(action, vite_server_factory, ui_session_factory, cfm_session):
    for i in range(26):
        cfm_session.call("create_profile", {"name": f"工作区 {i}"})
    vite = vite_server_factory()
    vite.start()
    ui = ui_session_factory(locale="zh-CN", cfm_session=cfm_session)
    page = ui.page
    page.set_viewport_size({"width": 1120, "height": 752})
    ui.goto(vite.base_url + "/")
    cards = page.get_by_role("article")
    expect(cards).to_have_count(26)
    scroll = page.locator(".glaze-scroll")
    if action == "scroll":
        trigger = cards.nth(5).locator("button[data-testid^=proxy-capsule-]")
        trigger.click()
        picker = page.get_by_test_id("proxy-capsule-popover")
        expect(picker).to_be_visible()
        page.mouse.move(415, 440)
        page.mouse.wheel(0, 920)
        expect(picker).to_have_count(0)
        expect(scroll).to_be_focused()
        page.keyboard.press("Escape")
        assert scroll.evaluate("el => el.scrollTop") > 800
    elif action == "return":
        for layout in ("grid", "list"):
            if layout == "list":
                page.get_by_test_id("profiles-layout-list").click()
            top = scroll.evaluate("el => { el.scrollTop = 587; return el.scrollTop; }")
            assert top > 500
            page.locator("button[data-nav=proxies]").click()
            expect(scroll).to_have_count(0)
            page.locator("button[data-nav=profiles]").click()
            page.wait_for_function(
                "top => Math.abs(document.querySelector('.glaze-scroll')?.scrollTop - top) < 2",
                arg=top, timeout=3000,
            )
    elif action == "focus":
        for source, destination in [
            (page.get_by_test_id("profiles-new-btn"), "quick-create-name-input"),
            (page.locator(".glaze-name").first, "profile-drawer"),
        ]:
            source.press("Enter")
            expect(page.get_by_test_id(destination)).to_be_visible()
            page.keyboard.press("Escape")
            expect(source).to_be_focused()
    else:
        page.evaluate("""() => {
            const toggle = document.querySelector('[data-testid=profiles-group-toggle]');
            const group = document.querySelector('.glaze-group');
            const avatar = document.querySelector('.glaze-avatar');
            const top = group.getBoundingClientRect().top;
            window.samples = [];
            toggle.click();
            function sample() {
                const r = avatar.getBoundingClientRect();
                samples.push([Math.abs(r.width/r.height - 1), Math.abs(group.getBoundingClientRect().top - top)]);
                if (samples.length < 18) requestAnimationFrame(sample);
            }
            requestAnimationFrame(sample);
        }""")
        page.wait_for_function("samples.length === 18")
        assert page.evaluate("samples.every(([ratio, shift]) => ratio < .02 && shift < 1)")
    ui.assert_clean()


@pytest.mark.tier1
@pytest.mark.ui
@pytest.mark.parametrize("zoom,theme", [(1, "light"), (1.5, "dark")])
def test_kernel_download_proxy_keeps_long_endpoints_visible(
    zoom, theme, vite_server_factory, ui_session_factory, cfm_session
):
    host = "a" * 60 + "." + "b" * 55 + ".example.test"
    proxy = cfm_session.call(
        "upsert_proxy", {"name": "测试线路", "host": host, "port": 17491, "protocol": "https"}
    )
    cfm_session.call("create_profile", {"name": "Example"})
    vite = vite_server_factory()
    vite.start()
    ui = ui_session_factory(locale="zh-CN", cfm_session=cfm_session)
    page = ui.page
    page.set_viewport_size({"width": 960, "height": 640})
    page.emulate_media(color_scheme=theme, reduced_motion="reduce")
    page.add_init_script(f"localStorage.setItem('cfm-ui-scale', '{zoom}')")
    ui.goto(vite.base_url + "/")
    page.get_by_test_id("titlebar-settings-btn").click()
    page.get_by_test_id("settings-nav-kernels").click()
    page.get_by_test_id("settings-kernel-advanced-toggle").click()
    trigger = page.get_by_test_id("settings-kernel-proxy-select")
    trigger.click()
    option = page.get_by_role("option").filter(has_text="测试线路")
    expect(option).to_contain_text(f"{host}:17491")
    option.scroll_into_view_if_needed()
    # Radix clips horizontal overflow on the viewport, even when the item itself fits.
    overflow = option.evaluate("""el => {
        const viewport = el.closest('[data-radix-select-viewport]');
        const range = document.createRange();
        range.selectNodeContents(el);
        return Math.max(...Array.from(range.getClientRects(),
            rect => rect.right - viewport.getBoundingClientRect().right));
    }""")
    assert overflow <= 1, overflow
    option.click()
    expect(trigger).to_have_attribute("title", f"测试线路 · {host}:17491")
    expect(trigger.get_by_text(":17491", exact=True)).to_be_in_viewport(ratio=1)
    assert trigger.evaluate("el => el.scrollWidth <= el.clientWidth + 1")
    page.get_by_test_id("settings-save-kernel-config").click()
    expect(page.get_by_text("内核下载设置已保存。")).to_be_visible()
    assert cfm_session.call("get_app_bootstrap", {})["settings"]["kernel_download_proxy_id"] == proxy["id"]
    ui.assert_clean()

import { describe, expect, it } from "vitest";
import { planProfileEdit, type ProfileEditValues } from "./profileEditMerge";

const base: ProfileEditValues = {
  name: "Old", group_id: null, proxy_id: "local", kernel_version: null, startup_urls: [],
  notes: "", status_badge: null, color: null, avatar_icon: null, browser_theme_color: null, cdp_enabled: false,
  clear_on_exit: {}, ubo_enabled: true, preset_id: "win-a", custom_overrides: {}, tag_ids: [], extension_ids: [],
  network_policy: {
    auto_proxy_align: true, strict_proxy: null, timezone_override: null, locale_language_override: null,
    locale_region_override: null, geolocation_override: null, webrtc_ipv4_only: true,
  },
};

describe("profile edit three-way patch", () => {
  it("merges individual exit choices without turning an untouched category off", () => {
    const edited = { ...base, clear_on_exit: { cache: true } };
    const latest = { ...base, clear_on_exit: { history: true } };
    expect(planProfileEdit(base, edited, latest).patch.clear_on_exit).toEqual({ history: true, cache: true });
    expect(planProfileEdit(edited, base, edited).patch.clear_on_exit).toEqual({ cache: false });
    expect(planProfileEdit(base, { ...base, clear_on_exit: { cookies: false } }, latest).patch).toEqual({});
  });
  it("changes and resets a browser theme independently of the profile marker", () => {
    const themed = { ...base, browser_theme_color: "#456789" };
    const marked = { ...base, color: "#345678" };
    expect(planProfileEdit(base, themed, marked)).toEqual({
      patch: { browser_theme_color: "#456789" }, conflict: false,
    });
    expect(planProfileEdit(themed, base, themed).patch).toEqual({ browser_theme_color: null });
  });
  it("writes only authored fields and preserves explicit clears", () => {
    const draft = { ...base, name: "Mine", proxy_id: null };
    const latest = { ...base, notes: "Newer note", tag_ids: ["new"] };
    expect(planProfileEdit(base, draft, latest)).toEqual({ patch: { name: "Mine", proxy_id: null }, conflict: false });
  });
  it("rebases individual network edits onto newer policy values", () => {
    const draft = { ...base, network_policy: { ...base.network_policy, strict_proxy: true } };
    const latest = { ...base, network_policy: { ...base.network_policy, locale_language_override: "fr" } };
    expect(planProfileEdit(base, draft, latest)).toEqual({
      patch: { network_policy: { ...latest.network_policy, strict_proxy: true } }, conflict: false,
    });
  });
  it("marks same-field conflicts and ignores already-applied edits", () => {
    const draft = { ...base, name: "My name" };
    expect(planProfileEdit(base, draft, { ...base, name: "Other name" }).conflict).toBe(true);
    expect(planProfileEdit(base, draft, draft)).toEqual({ patch: {}, conflict: false });
  });
  it("blocks conflicting policy changes without mistaking JSON key order for an edit", () => {
    const draft = { ...base, network_policy: { ...base.network_policy, timezone_override: "A" } };
    const latest = { ...base, network_policy: { ...base.network_policy, timezone_override: "B" } };
    expect(planProfileEdit(base, draft, latest).conflict).toBe(true);
    const initial = { ...base, custom_overrides: { a: 1, b: [2, 3] } };
    const formatted = { ...base, custom_overrides: { b: [2, 3], a: 1 } };
    expect(planProfileEdit(initial, formatted, initial)).toEqual({ patch: {}, conflict: false });
  });
});

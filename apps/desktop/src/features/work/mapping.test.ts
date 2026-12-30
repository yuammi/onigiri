import { describe, expect, it } from "vitest";
import { mapHeaders, preview } from "./mapping";
import type { ProxyNode } from "@/lib/api";
describe("migration preview", () => {
  it("keeps missing proxies and duplicate source IDs out of the plan", () => {
    const table = [
      ["名称", "来源", "user_id", "代理", "分组", "标签"],
      ["A", "", "a", "Missing", "Studio", ""],
      ["A", "", "a", "Local", "Studio", "test,test"],
      ["B", "", "a", "", "", ""],
    ];
    const rows = preview(
      table,
      mapHeaders(table[0]),
      "Example",
      "chromium",
      [],
      [{ id: "p", name: "Local" } as ProxyNode],
    );
    expect(rows.map((r) => r.reason)).toEqual(["noProxy", "", "duplicate"]);
    expect(rows[1].row).toMatchObject({
      proxy: "p",
      tags: ["test"],
      group: "Studio",
      engine: "chromium",
    });
  });
  it("blocks unmapped proxy columns instead of importing direct", () => {
    const table = [
      ["name", "proxy_host"],
      ["A", "example.org"],
    ];
    expect(
      preview(table, mapHeaders(table[0]), "CSV", "chromium", [], [])[0].reason,
    ).toBe("noProxy");
  });
  it("rejects unsafe URLs and leaves existing profiles untouched", () => {
    const table = [
      ["name", "url"],
      ["Alpha", ""],
      ["A", "file:///sample"],
      ["B", "https://example.org"],
    ];
    expect(
      preview(
        table,
        mapHeaders(table[0]),
        "CSV",
        "camoufox",
        ["alpha"],
        [],
      ).map((r) => r.reason),
    ).toEqual(["duplicate", "badUrl", ""]);
  });
});

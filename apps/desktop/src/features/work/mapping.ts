import type { MigrationRow, ProxyNode, EngineKind } from "@/lib/api";

const aliases = {
  name: [
    "name",
    "profile",
    "profilename",
    "browsername",
    "名称",
    "配置名称",
    "配置名",
    "环境名称",
    "窗口名称",
    "浏览器名称",
    "账号名称",
  ],
  external: [
    "id",
    "user_id",
    "userid",
    "profile_id",
    "browserid",
    "serial_number",
    "serialnumber",
    "编号",
    "序号",
    "用户id",
    "环境id",
  ],
  group: ["group", "groupname", "group_name", "分组", "组名", "分组名称"],
  tags: ["tags", "tag", "标签"],
  urls: [
    "url",
    "urls",
    "startup_urls",
    "startupurl",
    "启动页",
    "网址",
    "启动网址",
    "打开网址",
  ],
  notes: ["notes", "note", "remark", "remarks", "备注", "说明"],
  proxy: [
    "proxy",
    "proxyname",
    "proxy_id",
    "proxyid",
    "proxyhost",
    "user_proxy_config",
    "proxyip",
    "代理",
    "代理名称",
    "代理地址",
    "代理ip",
  ],
  engine: ["engine", "engine_kind", "内核", "浏览器内核"],
};
export type Field = keyof typeof aliases;
export const fields = Object.keys(aliases) as Field[];
export type Mapping = Record<Field, number>;
export function mapHeaders(header: string[]): Mapping {
  return Object.fromEntries(
    fields.map((key) => [
      key,
      header.findIndex((s) =>
        aliases[key].includes(s.trim().toLowerCase().replaceAll(" ", "")),
      ),
    ]),
  ) as Mapping;
}
export function preview(
  rows: string[][],
  map: Mapping,
  source: string,
  engine: EngineKind,
  known: string[],
  proxies: ProxyNode[],
) {
  const proxyCols = (rows[0] ?? [])
    .map((h, i) => (/proxy|代理/i.test(h) ? i : -1))
    .filter((i) => i >= 0);
  const names = new Set(known.map((s) => s.toLowerCase()));
  const ids = new Set<string>();
  return rows.slice(1).map((cells, i) => {
    const at = (field: Field) => cells[map[field]]?.trim() ?? "";
    const name = at("name"),
      external = at("external"),
      px = at("proxy"),
      kernel = at("engine").toLowerCase();
    const unmappedProxy = !px && proxyCols.some((i) => cells[i]?.trim());
    const matches = proxies.filter((p) => p.name === px || p.id === px);
    const urls = at("urls").split(/[|\n]/).filter(Boolean);
    const tags = Array.from(
      new Set(
        at("tags")
          .split(/[,，;；|]/)
          .map((t) => t.trim())
          .filter(Boolean),
      ),
    );
    const badUrl = urls.some((s) => {
      try {
        const u = new URL(s);
        return (
          !["http:", "https:"].includes(u.protocol) ||
          !!u.password ||
          !!u.username
        );
      } catch {
        return true;
      }
    });
    const kinds: Record<string, EngineKind> = {
      firefox: "camoufox",
      camoucat: "camoufox",
      camoufox: "camoufox",
      chrome: "chromium",
      chromium: "chromium",
    };
    const kind = kernel
      ? Object.hasOwn(kinds, kernel)
        ? kinds[kernel]
        : undefined
      : engine;
    const reason =
      !name || name === "[complex]"
        ? "missing"
        : names.has(name.toLowerCase()) || (external && ids.has(external))
          ? "duplicate"
          : !kind
            ? "unknownEngine"
            : badUrl
              ? "badUrl"
              : unmappedProxy ||
                  (px && !/^(direct|直连)$/i.test(px) && matches.length !== 1)
                ? "noProxy"
                : "";
    if (!reason) {
      names.add(name.toLowerCase());
      if (external) ids.add(external);
    }
    const row: MigrationRow = {
      name,
      group: at("group"),
      tags,
      urls,
      notes: at("notes"),
      engine: kind || engine,
      proxy:
        px && !/^(direct|直连)$/i.test(px) ? (matches[0]?.id ?? null) : null,
      external,
      source,
    };
    return { row, line: i + 2, reason };
  });
}

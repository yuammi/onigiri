/**
 * Clean-room structured profile search query DSL for Onigiri.
 *
 * Supports free-text search alongside field tokens (`status:running`,
 * `engine:chromium`, `os:windows`, `tag:work`, `group:"Client A"`,
 * `proxy:none|any`, `country:us`, `note:vip`, `id:abc`, `created:>=2026-01-01`,
 * `launched:>30d`, `launched:never`), negation (`-tag:old` / `!proxy:none`),
 * OR groups (`a or b`), unquoted comma alternatives (`tag:ads,seo`,
 * `group:"Client A","Client B"`), and exact matches (`tag:=prod`).
 *
 * Never throws: unknown tokens, invalid date specs, URLs (`https://x:8080`),
 * and times (`12:30`) degrade safely to plain-text search.
 */
import type { ProfileListItem, ProfileRuntimeStatus } from "./api";

export type SearchFieldKind =
  | "text"
  | "tags"
  | "id"
  | "lookup"
  | "enum"
  | "date";

export type SearchOp = "match" | "lt" | "lte" | "gt" | "gte";

export interface ProfileSearchFieldDef {
  readonly key: string;
  readonly aliases: readonly string[];
  readonly kind: SearchFieldKind;
  readonly values?: readonly string[];
}

export const PROFILE_SEARCH_FIELDS: readonly ProfileSearchFieldDef[] = [
  { key: "name", aliases: [], kind: "text" },
  { key: "note", aliases: ["notes"], kind: "text" },
  { key: "id", aliases: [], kind: "id" },
  { key: "tag", aliases: ["tags"], kind: "tags" },
  { key: "group", aliases: ["folder"], kind: "lookup" },
  { key: "proxy", aliases: [], kind: "lookup" },
  { key: "country", aliases: ["geo"], kind: "lookup" },
  {
    key: "os",
    aliases: [],
    kind: "enum",
    values: ["windows", "macos", "linux"],
  },
  {
    key: "engine",
    aliases: ["browser"],
    kind: "enum",
    values: ["camoufox", "chromium"],
  },
  {
    key: "status",
    aliases: [],
    kind: "enum",
    values: ["running", "stopped", "crashed"],
  },
  { key: "created", aliases: [], kind: "date" },
  { key: "launched", aliases: ["lastlaunch"], kind: "date" },
];

export const PROFILE_SEARCH_EXAMPLES = [
  "status:running engine:chromium",
  "proxy:none -tag:archived",
  "os:windows,macos launched:>30d",
] as const;

const FIELD_MAP = new Map<string, ProfileSearchFieldDef>(
  PROFILE_SEARCH_FIELDS.flatMap((field) =>
    [field.key, ...field.aliases].map((token) => [token, field] as const)
  )
);

const DURATION_MS: Readonly<Record<string, number>> = {
  h: 3_600_000,
  d: 86_400_000,
  w: 604_800_000,
  m: 2_592_000_000,
  y: 31_536_000_000,
};

type SeparatorDef = readonly [token: string, op: SearchOp, invert: boolean];

const OPERATORS: readonly SeparatorDef[] = [
  [">=", "gte", false],
  ["<=", "lte", false],
  ["!=", "match", true],
  [":", "match", false],
  [">", "gt", false],
  ["<", "lt", false],
];

interface QuotedChar {
  readonly ch: string;
  readonly quoted: boolean;
}

export interface SearchFieldValue {
  readonly value: string;
  readonly quoted: boolean;
}

export type SearchTerm =
  | {
      readonly type: "text";
      readonly value: string;
      readonly negated: boolean;
    }
  | {
      readonly type: "field";
      readonly field: ProfileSearchFieldDef;
      readonly op: SearchOp;
      readonly values: readonly SearchFieldValue[];
      readonly negated: boolean;
      readonly exact: boolean;
    };

export interface ParsedProfileQuery {
  readonly groups: readonly (readonly SearchTerm[])[];
  readonly isEmpty: boolean;
  readonly hasStructuredTerms: boolean;
}

export interface ProfileQueryProxyInfo {
  readonly name: string;
  readonly host?: string;
  readonly country?: string | null;
}

export interface ProfileQueryContext {
  readonly liveStatuses: Readonly<Record<string, ProfileRuntimeStatus>>;
  readonly groupNames?: ReadonlyMap<string, string>;
  readonly tagNames?: ReadonlyMap<string, string>;
  readonly proxies?: ReadonlyMap<string, ProfileQueryProxyInfo>;
  readonly now?: number;
}

function tokenize(raw: string): QuotedChar[][] {
  const tokens: QuotedChar[][] = [];
  let current: QuotedChar[] = [];
  let inQuotes = false;

  for (const ch of raw) {
    if (ch === '"') {
      inQuotes = !inQuotes;
      continue;
    }
    if (!inQuotes && /\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = [];
      }
      continue;
    }
    current.push({ ch, quoted: inQuotes });
  }

  if (current.length > 0) {
    tokens.push(current);
  }
  return tokens;
}

function charsToString(chars: readonly QuotedChar[]): string {
  return chars.map((entry) => entry.ch).join("");
}

function splitUnquoted(
  chars: readonly QuotedChar[],
  sep: string
): SearchFieldValue[] {
  const result: SearchFieldValue[] = [];
  let current = "";
  let hasQuotedChar = false;

  for (const entry of chars) {
    if (entry.ch === sep && !entry.quoted) {
      if (current.length > 0) {
        result.push({ value: current.toLowerCase(), quoted: hasQuotedChar });
      }
      current = "";
      hasQuotedChar = false;
    } else {
      current += entry.ch;
      if (entry.quoted) {
        hasQuotedChar = true;
      }
    }
  }

  if (current.length > 0) {
    result.push({ value: current.toLowerCase(), quoted: hasQuotedChar });
  }
  return result;
}

function matchSeparatorAt(
  chars: readonly QuotedChar[],
  idx: number
): SeparatorDef | null {
  for (const entry of OPERATORS) {
    const [token] = entry;
    let matched = true;
    for (let offset = 0; offset < token.length; offset += 1) {
      const cell = chars[idx + offset];
      if (!cell || cell.quoted || cell.ch !== token[offset]) {
        matched = false;
        break;
      }
    }
    if (matched) {
      return entry;
    }
  }
  return null;
}

type DateSpec =
  | { readonly kind: "never" }
  | { readonly kind: "any" }
  | { readonly kind: "rel"; readonly ms: number }
  | { readonly kind: "abs"; readonly start: number; readonly end: number };

function parseDateSpec(raw: string): DateSpec | null {
  if (raw === "never" || raw === "none") {
    return { kind: "never" };
  }
  if (raw === "any") {
    return { kind: "any" };
  }

  const rel = /^(\d+)([hdwmy])$/.exec(raw);
  if (rel) {
    const amount = Number.parseInt(rel[1], 10);
    const unitMs = DURATION_MS[rel[2]];
    if (Number.isFinite(amount) && unitMs !== undefined) {
      return { kind: "rel", ms: amount * unitMs };
    }
    return null;
  }

  const abs = /^(\d{4})(?:-(\d{2})(?:-(\d{2}))?)?$/.exec(raw);
  if (!abs) {
    return null;
  }

  const year = Number.parseInt(abs[1], 10);
  if (!abs[2]) {
    return {
      kind: "abs",
      start: new Date(year, 0, 1).getTime(),
      end: new Date(year + 1, 0, 1).getTime(),
    };
  }

  const month = Number.parseInt(abs[2], 10);
  if (month < 1 || month > 12) {
    return null;
  }
  if (!abs[3]) {
    return {
      kind: "abs",
      start: new Date(year, month - 1, 1).getTime(),
      end: new Date(year, month, 1).getTime(),
    };
  }

  const day = Number.parseInt(abs[3], 10);
  const date = new Date(year, month - 1, day);
  if (date.getMonth() !== month - 1 || date.getDate() !== day) {
    return null;
  }
  return {
    kind: "abs",
    start: date.getTime(),
    end: new Date(year, month - 1, day + 1).getTime(),
  };
}

function buildTerm(chars: readonly QuotedChar[]): SearchTerm | null {
  let negated = false;
  let body = chars;

  if (
    body.length > 1 &&
    !body[0].quoted &&
    (body[0].ch === "-" || body[0].ch === "!")
  ) {
    negated = true;
    body = body.slice(1);
  }

  const asFree = (): SearchTerm | null => {
    const value = charsToString(body).trim().toLowerCase();
    return value ? { type: "text", value, negated } : null;
  };

  let hit: { readonly at: number; readonly sep: SeparatorDef } | null = null;
  for (let i = 0; i < body.length && !hit; i += 1) {
    if (!body[i].quoted) {
      const sep = matchSeparatorAt(body, i);
      if (sep) {
        hit = { at: i, sep };
      }
    }
  }

  if (!hit || hit.at === 0) {
    return asFree();
  }

  const fieldKey = charsToString(body.slice(0, hit.at)).toLowerCase();
  const field = FIELD_MAP.get(fieldKey);
  if (!field) {
    return asFree();
  }

  let op: SearchOp = hit.sep[1];
  let valueChars = body.slice(hit.at + hit.sep[0].length);

  if (hit.sep[0] === ":") {
    const inner = matchSeparatorAt(valueChars, 0);
    if (inner && inner[1] !== "match") {
      op = inner[1];
      valueChars = valueChars.slice(inner[0].length);
    }
  }

  if (op !== "match" && field.kind !== "date") {
    return asFree();
  }
  if (valueChars.length === 0) {
    return null;
  }

  let exact = false;
  if (!valueChars[0].quoted && valueChars[0].ch === "=") {
    exact = true;
    valueChars = valueChars.slice(1);
    if (valueChars.length === 0) {
      return null;
    }
  }

  const values = splitUnquoted(valueChars, ",");
  if (values.length === 0) {
    return null;
  }

  if (field.kind === "date") {
    const allValid = values.every((entry) => parseDateSpec(entry.value) !== null);
    if (!allValid) {
      return asFree();
    }
  }

  const termNegated = hit.sep[2] ? !negated : negated;
  return {
    type: "field",
    field,
    op,
    values,
    negated: termNegated,
    exact,
  };
}

export function parseProfileQuery(raw: string): ParsedProfileQuery {
  const groups: SearchTerm[][] = [];
  let pendingOr = false;
  let hasStructuredTerms = false;

  for (const chars of tokenize(raw)) {
    const isUnquotedOr =
      !chars.some((entry) => entry.quoted) &&
      charsToString(chars).toLowerCase() === "or";
    if (isUnquotedOr) {
      pendingOr = groups.length > 0;
      continue;
    }

    const term = buildTerm(chars);
    if (!term) {
      continue;
    }

    if (term.type === "field" || term.negated) {
      hasStructuredTerms = true;
    }

    if (pendingOr && groups.length > 0) {
      hasStructuredTerms = true;
      groups[groups.length - 1].push(term);
    } else {
      groups.push([term]);
    }
    pendingOr = false;
  }

  return {
    groups,
    isEmpty: groups.length === 0,
    hasStructuredTerms,
  };
}

function toEpochMs(epoch: number | null | undefined): number | null {
  if (epoch == null || !Number.isFinite(epoch) || epoch <= 0) {
    return null;
  }
  return epoch < 1e11 ? epoch * 1000 : epoch;
}

function matchDate(
  epoch: number | null | undefined,
  op: SearchOp,
  rawSpec: string,
  now: number
): boolean {
  const spec = parseDateSpec(rawSpec);
  if (!spec) {
    return false;
  }
  const ms = toEpochMs(epoch);
  if (spec.kind === "never") {
    return ms === null;
  }
  if (spec.kind === "any") {
    return ms !== null;
  }
  if (ms === null) {
    return false;
  }

  if (spec.kind === "rel") {
    const cutoff = now - spec.ms;
    if (op === "gt") return ms < cutoff;
    if (op === "gte") return ms <= cutoff;
    if (op === "lt") return ms > cutoff;
    return ms >= cutoff;
  }

  if (op === "lt") return ms < spec.start;
  if (op === "lte") return ms < spec.end;
  if (op === "gt") return ms >= spec.end;
  if (op === "gte") return ms >= spec.start;
  return ms >= spec.start && ms < spec.end;
}

interface CandidateSet {
  readonly present: boolean;
  readonly vals: readonly string[];
}

function singleCandidate(value: string | null | undefined): CandidateSet {
  return value
    ? { present: true, vals: [value.toLowerCase()] }
    : { present: false, vals: [] };
}

function fieldCandidates(
  item: ProfileListItem,
  key: string,
  ctx: ProfileQueryContext
): CandidateSet {
  switch (key) {
    case "name":
      return singleCandidate(item.name);
    case "note":
      return singleCandidate(item.notes);
    case "id":
      return { present: true, vals: [item.id.toLowerCase()] };
    case "tag": {
      const vals = item.tag_ids.flatMap((id) => {
        const label = ctx.tagNames?.get(id);
        return label
          ? [label.toLowerCase(), id.toLowerCase()]
          : [id.toLowerCase()];
      });
      return { present: item.tag_ids.length > 0, vals };
    }
    case "group": {
      if (!item.group_id) {
        return { present: false, vals: [] };
      }
      const groupName = ctx.groupNames?.get(item.group_id);
      const vals = groupName
        ? [groupName.toLowerCase(), item.group_id.toLowerCase()]
        : [item.group_id.toLowerCase()];
      return { present: true, vals };
    }
    case "proxy": {
      if (!item.proxy_id) {
        return { present: false, vals: [] };
      }
      const proxy = ctx.proxies?.get(item.proxy_id);
      const vals = [item.proxy_id.toLowerCase()];
      if (proxy?.name) {
        vals.push(proxy.name.toLowerCase());
      }
      if (proxy?.host) {
        vals.push(proxy.host.toLowerCase());
      }
      return { present: true, vals };
    }
    case "country":
      return singleCandidate(
        item.proxy_id ? ctx.proxies?.get(item.proxy_id)?.country : null
      );
    case "os":
      return singleCandidate(item.target_os);
    case "engine":
      return singleCandidate(item.engine_kind ?? "camoufox");
    case "status": {
      const status = ctx.liveStatuses[item.id] ?? item.runtime_status;
      if (
        item.runtime_status === "external_running" ||
        status === "external_running" ||
        status === "running" ||
        status === "starting" ||
        status === "checking_proxy"
      ) {
        return singleCandidate("running");
      }
      return singleCandidate(status === "crashed" ? "crashed" : "stopped");
    }
    default:
      return { present: false, vals: [] };
  }
}

function matchTerm(
  item: ProfileListItem,
  term: SearchTerm,
  ctx: ProfileQueryContext
): boolean {
  if (term.type === "text") {
    const query = term.value;
    const proxy = item.proxy_id ? ctx.proxies?.get(item.proxy_id) : undefined;
    const groupName = item.group_id
      ? ctx.groupNames?.get(item.group_id)
      : undefined;
    return (
      item.name.toLowerCase().includes(query) ||
      item.notes.toLowerCase().includes(query) ||
      item.id.toLowerCase().startsWith(query) ||
      (item.primary_email?.toLowerCase().includes(query) ?? false) ||
      (item.status_badge?.toLowerCase().includes(query) ?? false) ||
      (groupName?.toLowerCase().includes(query) ?? false) ||
      (proxy?.name.toLowerCase().includes(query) ?? false) ||
      (proxy?.host?.toLowerCase().includes(query) ?? false) ||
      item.tag_ids.some((id) =>
        (ctx.tagNames?.get(id) ?? id).toLowerCase().includes(query)
      )
    );
  }

  if (term.field.kind === "date") {
    const timestamp =
      term.field.key === "created" ? item.created_at : item.last_used_at;
    const now = ctx.now ?? Date.now();
    return term.values.some((entry) =>
      matchDate(timestamp, term.op, entry.value, now)
    );
  }

  const actual = fieldCandidates(item, term.field.key, ctx);
  const prefixOnly =
    term.field.kind === "id" ||
    term.field.kind === "enum" ||
    term.field.key === "country";

  return term.values.some((entry) => {
    if (!entry.quoted && !term.exact) {
      if (entry.value === "none") {
        return !actual.present;
      }
      if (entry.value === "any") {
        return actual.present;
      }
    }
    return actual.vals.some((candidate) => {
      if (term.exact) {
        return candidate === entry.value;
      }
      return prefixOnly
        ? candidate.startsWith(entry.value)
        : candidate.includes(entry.value);
    });
  });
}

export function matchesProfileQuery(
  item: ProfileListItem,
  parsed: ParsedProfileQuery,
  ctx: ProfileQueryContext
): boolean {
  if (parsed.isEmpty) {
    return true;
  }
  return parsed.groups.every((orGroup) =>
    orGroup.some((term) => {
      const hit = matchTerm(item, term, ctx);
      return term.negated ? !hit : hit;
    })
  );
}

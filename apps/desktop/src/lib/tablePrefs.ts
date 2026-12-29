/**
 * Local-first table preferences, saved views, row pinning, density,
 * view-aware column visibility, range/invert selection, and reusable
 * profile templates for Onigiri.
 */
import type { EngineKind, TargetOs } from "./api";

export type TableDensity = "comfortable" | "compact";

export type ProfileColumnId =
  | "proxy"
  | "totp"
  | "device"
  | "group"
  | "tags"
  | "notes";

export const HIDEABLE_PROFILE_COLUMNS: readonly ProfileColumnId[] = [
  "proxy",
  "totp",
  "device",
  "group",
  "tags",
  "notes",
];

export const GRID_HIDEABLE_COLUMNS: readonly ProfileColumnId[] = [
  "proxy",
  "totp",
  "device",
  "tags",
];

export const LIST_HIDEABLE_COLUMNS: readonly ProfileColumnId[] = [
  "proxy",
  "totp",
  "device",
  "group",
  "notes",
];

export interface SavedProfileView {
  id: string;
  name: string;
  query: string;
  groupId: string | null;
  tagId: string | null;
  engineKind: EngineKind | null;
  hiddenColumns: ProfileColumnId[];
}

export interface ProfileTemplate {
  id: string;
  name: string;
  engineType: EngineKind;
  kernelVersion: string | null;
  targetOs: TargetOs;
  presetId: string | null;
  groupId: string | null;
  tagIds: string[];
  proxyId: string | null;
  notes: string;
  startupUrls: string[];
  uboEnabled: boolean;
  cdpEnabled: boolean;
  autoProxyAlign: boolean;
  strictProxy: boolean | null;
  webrtcIpv4Only: boolean;
  extensionIds: string[];
  customOverrides: Record<string, unknown>;
  createdAt: number;
}

export interface ProfileTablePrefs {
  density: TableDensity;
  hiddenColumns: ProfileColumnId[];
  pinnedIds: string[];
  views: SavedProfileView[];
  templates: ProfileTemplate[];
}

export type UpsertResult<T> =
  | { ok: true; items: T[] }
  | { ok: false; reason: "empty" | "limit" };

export const TABLE_PREFS_STORAGE_KEY = "cfm.profileTablePrefs.v1";
export const TABLE_VIEW_LIMIT = 24;
export const TEMPLATE_LIMIT = 32;

export const DEFAULT_TABLE_PREFS: ProfileTablePrefs = {
  density: "comfortable",
  hiddenColumns: [],
  pinnedIds: [],
  views: [],
  templates: [],
};

const VALID_COLUMNS = new Set<string>(HIDEABLE_PROFILE_COLUMNS);
const FORBIDDEN_OVERRIDE_KEYS = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

let fallbackIdSeq = 0;

function generatePrefId(prefix: string): string {
  const uuid = globalThis.crypto?.randomUUID?.();
  if (typeof uuid === "string" && uuid.length > 0) {
    return `${prefix}-${uuid}`;
  }
  const id = `${prefix}-${Date.now()}-${fallbackIdSeq}`;
  fallbackIdSeq += 1;
  return id;
}

function createEmptyPrefs(): ProfileTablePrefs {
  return {
    density: "comfortable",
    hiddenColumns: [],
    pinnedIds: [],
    views: [],
    templates: [],
  };
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function isEngineKind(value: unknown): value is EngineKind {
  return value === "camoufox" || value === "chromium";
}

function isTargetOs(value: unknown): value is TargetOs {
  return value === "windows" || value === "macos" || value === "linux";
}

function isProfileColumnId(value: unknown): value is ProfileColumnId {
  return typeof value === "string" && VALID_COLUMNS.has(value);
}

function dedupeStrings(items: readonly string[]): string[] {
  return Array.from(new Set(items));
}

function sanitizeColumnList(raw: unknown): ProfileColumnId[] | null {
  if (!Array.isArray(raw)) {
    return null;
  }
  const result: ProfileColumnId[] = [];
  const seen = new Set<ProfileColumnId>();
  for (const item of raw) {
    if (!isProfileColumnId(item)) {
      continue;
    }
    if (!seen.has(item)) {
      seen.add(item);
      result.push(item);
    }
  }
  return result;
}

function cloneSafeOverrides(
  raw: Record<string, unknown>
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(raw)) {
    if (!FORBIDDEN_OVERRIDE_KEYS.has(key)) {
      out[key] = value;
    }
  }
  return out;
}

function sanitizeSavedView(raw: unknown): SavedProfileView | null {
  if (!isPlainRecord(raw)) {
    return null;
  }
  if (
    !isNonEmptyString(raw.id) ||
    !isNonEmptyString(raw.name) ||
    typeof raw.query !== "string" ||
    !isNullableString(raw.groupId) ||
    !isNullableString(raw.tagId)
  ) {
    return null;
  }
  if (raw.engineKind !== null && !isEngineKind(raw.engineKind)) {
    return null;
  }
  if (!Array.isArray(raw.hiddenColumns)) {
    return null;
  }
  if (!raw.hiddenColumns.every((item) => typeof item === "string")) {
    return null;
  }
  const hiddenColumns = sanitizeColumnList(raw.hiddenColumns);
  if (hiddenColumns === null) {
    return null;
  }
  const name = raw.name.trim().slice(0, 64);
  if (!name) {
    return null;
  }

  return {
    id: raw.id,
    name,
    query: raw.query,
    groupId: raw.groupId,
    tagId: raw.tagId,
    engineKind: raw.engineKind,
    hiddenColumns,
  };
}

function sanitizeProfileTemplate(raw: unknown): ProfileTemplate | null {
  if (!isPlainRecord(raw)) {
    return null;
  }
  if (
    !isNonEmptyString(raw.id) ||
    !isNonEmptyString(raw.name) ||
    !isEngineKind(raw.engineType) ||
    !isTargetOs(raw.targetOs) ||
    !isNullableString(raw.presetId) ||
    !isNullableString(raw.groupId) ||
    !isStringArray(raw.tagIds) ||
    !isNullableString(raw.proxyId) ||
    typeof raw.notes !== "string" ||
    !isStringArray(raw.startupUrls) ||
    typeof raw.uboEnabled !== "boolean" ||
    typeof raw.cdpEnabled !== "boolean" ||
    typeof raw.autoProxyAlign !== "boolean" ||
    (raw.strictProxy !== null && typeof raw.strictProxy !== "boolean") ||
    typeof raw.webrtcIpv4Only !== "boolean" ||
    !isStringArray(raw.extensionIds) ||
    !isPlainRecord(raw.customOverrides) ||
    typeof raw.createdAt !== "number" ||
    !Number.isFinite(raw.createdAt)
  ) {
    return null;
  }

  const name = raw.name.trim().slice(0, 60);
  if (!name) {
    return null;
  }

  const kernelVersion =
    typeof raw.kernelVersion === "string" &&
    raw.kernelVersion.trim().length > 0
      ? raw.kernelVersion.trim()
      : null;

  return {
    id: raw.id,
    name,
    engineType: raw.engineType,
    kernelVersion,
    targetOs: raw.targetOs,
    presetId: raw.presetId,
    groupId: raw.groupId,
    tagIds: dedupeStrings(raw.tagIds),
    proxyId: raw.proxyId,
    notes: raw.notes,
    startupUrls: [...raw.startupUrls],
    uboEnabled: raw.uboEnabled,
    cdpEnabled: raw.cdpEnabled,
    autoProxyAlign: raw.autoProxyAlign,
    strictProxy: raw.strictProxy,
    webrtcIpv4Only: raw.webrtcIpv4Only,
    extensionIds: dedupeStrings(raw.extensionIds),
    customOverrides: cloneSafeOverrides(raw.customOverrides),
    createdAt: raw.createdAt,
  };
}

function sanitizeUniqueItems<T extends { id: string }>(
  raw: unknown,
  sanitize: (item: unknown) => T | null,
  limit: number
): T[] {
  if (!Array.isArray(raw)) {
    return [];
  }
  const result: T[] = [];
  const seenIds = new Set<string>();
  for (const entry of raw) {
    if (result.length >= limit) {
      break;
    }
    const clean = sanitize(entry);
    if (!clean || seenIds.has(clean.id)) {
      continue;
    }
    seenIds.add(clean.id);
    result.push(clean);
  }
  return result;
}

export function loadProfileTablePrefs(): ProfileTablePrefs {
  if (typeof window === "undefined") {
    return createEmptyPrefs();
  }
  try {
    const raw = window.localStorage.getItem(TABLE_PREFS_STORAGE_KEY);
    if (!raw) {
      return createEmptyPrefs();
    }
    const parsed: unknown = JSON.parse(raw);
    if (!isPlainRecord(parsed)) {
      return createEmptyPrefs();
    }

    const density: TableDensity =
      parsed.density === "compact" ? "compact" : "comfortable";
    const hiddenColumns = sanitizeColumnList(parsed.hiddenColumns) ?? [];
    const pinnedIds = Array.isArray(parsed.pinnedIds)
      ? dedupeStrings(
          parsed.pinnedIds.filter((item): item is string =>
            isNonEmptyString(item)
          )
        )
      : [];
    const views = sanitizeUniqueItems(
      parsed.views,
      sanitizeSavedView,
      TABLE_VIEW_LIMIT
    );
    const templates = sanitizeUniqueItems(
      parsed.templates,
      sanitizeProfileTemplate,
      TEMPLATE_LIMIT
    );

    return {
      density,
      hiddenColumns,
      pinnedIds,
      views,
      templates,
    };
  } catch {
    return createEmptyPrefs();
  }
}

export function saveProfileTablePrefs(prefs: ProfileTablePrefs): void {
  if (typeof window === "undefined") {
    return;
  }
  try {
    window.localStorage.setItem(TABLE_PREFS_STORAGE_KEY, JSON.stringify(prefs));
  } catch {
    // Ignore storage quota errors in restricted webviews.
  }
}

export function togglePinnedIds(
  current: readonly string[],
  ids: readonly string[]
): string[] {
  if (ids.length === 0) {
    return [...current];
  }
  const currentSet = new Set(current);
  if (ids.every((id) => currentSet.has(id))) {
    const toRemove = new Set(ids);
    return current.filter((id) => !toRemove.has(id));
  }
  const additions = dedupeStrings(ids.filter((id) => !currentSet.has(id)));
  return [...current, ...additions];
}

export function pinnedFirst<T>(
  rows: readonly T[],
  getId: (row: T) => string,
  pinned: ReadonlySet<string>
): T[] {
  if (pinned.size === 0) {
    return [...rows];
  }
  const top: T[] = [];
  const rest: T[] = [];
  for (const row of rows) {
    if (pinned.has(getId(row))) {
      top.push(row);
    } else {
      rest.push(row);
    }
  }
  return [...top, ...rest];
}

export function upsertSavedView(
  views: readonly SavedProfileView[],
  next: Omit<SavedProfileView, "id"> & { id?: string }
): UpsertResult<SavedProfileView> {
  const name = next.name.trim().slice(0, 64);
  if (!name) {
    return { ok: false, reason: "empty" };
  }

  const normalizedKey = name.toLowerCase();
  const hiddenColumns = sanitizeColumnList(next.hiddenColumns) ?? [];
  const existingIdx = views.findIndex(
    (view) => view.name.toLowerCase() === normalizedKey
  );

  if (existingIdx >= 0) {
    const items = views.map((view, idx) =>
      idx === existingIdx
        ? {
            id: view.id,
            name,
            query: next.query,
            groupId: next.groupId,
            tagId: next.tagId,
            engineKind: next.engineKind,
            hiddenColumns,
          }
        : view
    );
    return { ok: true, items };
  }

  if (views.length >= TABLE_VIEW_LIMIT) {
    return { ok: false, reason: "limit" };
  }

  const id = isNonEmptyString(next.id) ? next.id : generatePrefId("view");
  return {
    ok: true,
    items: [
      ...views,
      {
        id,
        name,
        query: next.query,
        groupId: next.groupId,
        tagId: next.tagId,
        engineKind: next.engineKind,
        hiddenColumns,
      },
    ],
  };
}

export function upsertProfileTemplate(
  templates: readonly ProfileTemplate[],
  next: Omit<ProfileTemplate, "id" | "createdAt"> & { id?: string }
): UpsertResult<ProfileTemplate> {
  const name = next.name.trim().slice(0, 60);
  if (!name) {
    return { ok: false, reason: "empty" };
  }

  const normalizedKey = name.toLowerCase();
  const existingIdx = templates.findIndex(
    (template) => template.name.toLowerCase() === normalizedKey
  );

  const normalizedBody = {
    name,
    engineType: next.engineType,
    kernelVersion:
      typeof next.kernelVersion === "string" &&
      next.kernelVersion.trim().length > 0
        ? next.kernelVersion.trim()
        : null,
    targetOs: next.targetOs,
    presetId: next.presetId,
    groupId: next.groupId,
    tagIds: dedupeStrings(next.tagIds),
    proxyId: next.proxyId,
    notes: next.notes,
    startupUrls: [...next.startupUrls],
    uboEnabled: next.uboEnabled,
    cdpEnabled: next.cdpEnabled,
    autoProxyAlign: next.autoProxyAlign,
    strictProxy: next.strictProxy,
    webrtcIpv4Only: next.webrtcIpv4Only,
    extensionIds: dedupeStrings(next.extensionIds),
    customOverrides: cloneSafeOverrides(next.customOverrides),
  };

  if (existingIdx >= 0) {
    const items = templates.map((template, idx) =>
      idx === existingIdx
        ? {
            id: template.id,
            createdAt: template.createdAt,
            ...normalizedBody,
          }
        : template
    );
    return { ok: true, items };
  }

  if (templates.length >= TEMPLATE_LIMIT) {
    return { ok: false, reason: "limit" };
  }

  const id = isNonEmptyString(next.id) ? next.id : generatePrefId("tpl");
  return {
    ok: true,
    items: [
      ...templates,
      {
        id,
        createdAt: Date.now(),
        ...normalizedBody,
      },
    ],
  };
}

export function selectIdRange(
  orderedIds: readonly string[],
  current: ReadonlySet<string>,
  anchor: string | null,
  target: string,
  checked: boolean,
  extend: boolean
): Set<string> {
  const end = orderedIds.indexOf(target);
  if (end === -1) {
    return new Set(current);
  }
  const start = extend && anchor ? orderedIds.indexOf(anchor) : -1;
  const span =
    start === -1
      ? [target]
      : orderedIds.slice(Math.min(start, end), Math.max(start, end) + 1);
  const next = new Set(current);
  for (const id of span) {
    if (checked) {
      next.add(id);
    } else {
      next.delete(id);
    }
  }
  return next;
}

export function invertIdSelection(
  orderedIds: readonly string[],
  current: ReadonlySet<string>
): Set<string> {
  const next = new Set<string>();
  for (const id of orderedIds) {
    if (!current.has(id)) {
      next.add(id);
    }
  }
  return next;
}

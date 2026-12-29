import type { ClearOnExit } from "@/lib/bindings";
import type { NetworkPolicy, ProfileDetailResponse, UpdateProfileRequest } from "@/lib/api";

// All keys are present in an editor snapshot. Omission in an outgoing patch
// means “do not write”; an explicit null still means “clear this field”.
export function profileEditValues(detail: ProfileDetailResponse) {
  const p = detail.profile;
  return {
    name: p.name, group_id: p.group_id, proxy_id: p.proxy_id,
    kernel_version: p.kernel_version, startup_urls: p.startup_urls, notes: p.notes,
    status_badge: p.status_badge, color: p.color, avatar_icon: p.avatar_icon ?? null,
    clear_on_exit: p.clear_on_exit ?? {},
    browser_theme_color: p.browser_theme_color ?? null,
    cdp_enabled: Boolean(detail.cdp_enabled ?? p.cdp_enabled), ubo_enabled: p.ubo_enabled,
    preset_id: detail.fingerprint.preset_id, network_policy: detail.fingerprint.network_policy,
    custom_overrides: detail.fingerprint.custom_overrides ?? {},
    tag_ids: detail.tags.map((tag) => tag.id).sort(), extension_ids: [...detail.extension_ids].sort(),
  };
}
export type ProfileEditValues = ReturnType<typeof profileEditValues>;

function equivalent(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (!a || !b || typeof a !== "object" || typeof b !== "object") return false;
  if (Array.isArray(a) || Array.isArray(b)) {
    return Array.isArray(a) && Array.isArray(b) && a.length === b.length &&
      a.every((v, i) => equivalent(v, b[i]));
  }
  const left = Object.entries(a);
  const right = b as Record<string, unknown>;
  return left.length === Object.keys(right).length && left.every(
    ([key, value]) => Object.prototype.hasOwnProperty.call(right, key) && equivalent(value, right[key])
  );
}

function changedFields<T extends object>(base: T, draft: T, latest: T) {
  const changes: Partial<T> = {};
  let conflict = false;
  for (const key of Object.keys(base) as (keyof T)[]) {
    if (equivalent(draft[key], base[key]) || equivalent(draft[key], latest[key])) continue;
    if (!equivalent(latest[key], base[key])) conflict = true;
    changes[key] = draft[key];
  }
  return { changes, conflict };
}

/** Only author-owned edits are writable. NetworkPolicy is a whole-object IPC
 * field, so rebase its individual edits onto the latest policy before sending. */
export function planProfileEdit(base: ProfileEditValues, draft: ProfileEditValues, latest: ProfileEditValues) {
  const { network_policy: basePolicy, clear_on_exit: baseCleanup, ...baseFields } = base;
  const { network_policy: draftPolicy, clear_on_exit: draftCleanup, ...draftFields } = draft;
  const { network_policy: latestPolicy, clear_on_exit: latestCleanup, ...latestFields } = latest;
  const fields = changedFields(baseFields, draftFields, latestFields);
  const policy = changedFields<NetworkPolicy>(basePolicy, draftPolicy, latestPolicy);
  const defaults = { cookies: false, history: false, cache: false };
  const cleanup = changedFields<ClearOnExit>(
    { ...defaults, ...baseCleanup }, { ...defaults, ...draftCleanup }, { ...defaults, ...latestCleanup }
  );
  const patch: UpdateProfileRequest = { ...fields.changes };
  if (Object.keys(cleanup.changes).length) patch.clear_on_exit = { ...latestCleanup, ...cleanup.changes };
  if (Object.keys(policy.changes).length) patch.network_policy = { ...latestPolicy, ...policy.changes };
  return { patch, conflict: fields.conflict || policy.conflict || cleanup.conflict };
}

import type { EngineKind, RemoteKernelRelease } from "./bindings";
import { isKernelMissingError, normalizeToCfmAppError } from "./errors";

export interface GroupedKernelRelease {
  readonly groupKey: string;
  readonly primary: RemoteKernelRelease;
  readonly olderPatches: readonly RemoteKernelRelease[];
  readonly isLatest: boolean;
}

export type MissingKernelErrorCode =
  | "KERNEL_NOT_INSTALLED"
  | "KERNEL_NOT_FOUND"
  | "KERNEL_BINARY_MISSING";

export interface ResolvedMissingKernel {
  engine: EngineKind;
  errorCode: MissingKernelErrorCode;
  missingVersion: string | null;
}

interface MutableGroupedKernelRelease {
  readonly groupKey: string;
  readonly primary: RemoteKernelRelease;
  readonly olderPatches: RemoteKernelRelease[];
  readonly isLatest: boolean;
}

/**
 * Groups upstream kernel releases while preserving newest-first upstream order.
 * Index 0 is always marked `isLatest: true`.
 *
 * - For `chromium`, entries sharing the same non-empty `chromium_version` are
 *   collapsed under their first (newest) release as `olderPatches`. Entries
 *   without a `chromium_version` remain standalone groups keyed by
 *   `${version}::${tag_name}`.
 * - For `camoufox`, each release remains its own standalone group.
 */
export function groupRemoteKernelReleases(
  releases: readonly RemoteKernelRelease[],
  engine: EngineKind
): GroupedKernelRelease[] {
  if (releases.length === 0) {
    return [];
  }

  if (engine === "camoufox") {
    return releases.map((release, index) => ({
      groupKey: release.version,
      primary: release,
      olderPatches: [],
      isLatest: index === 0,
    }));
  }

  const groups: MutableGroupedKernelRelease[] = [];
  const byChromiumVersion = new Map<string, MutableGroupedKernelRelease>();

  for (let index = 0; index < releases.length; index += 1) {
    const release = releases[index];
    const chromiumVersion =
      typeof release.chromium_version === "string"
        ? release.chromium_version.trim()
        : "";

    if (chromiumVersion.length > 0) {
      const existing = byChromiumVersion.get(chromiumVersion);
      if (existing) {
        existing.olderPatches.push(release);
        continue;
      }
      const group: MutableGroupedKernelRelease = {
        groupKey: chromiumVersion,
        primary: release,
        olderPatches: [],
        isLatest: index === 0,
      };
      byChromiumVersion.set(chromiumVersion, group);
      groups.push(group);
      continue;
    }

    groups.push({
      groupKey: `${release.version}::${release.tag_name}`,
      primary: release,
      olderPatches: [],
      isLatest: index === 0,
    });
  }

  return groups;
}

function isMissingKernelErrorCode(code: string): code is MissingKernelErrorCode {
  return (
    code === "KERNEL_NOT_INSTALLED" ||
    code === "KERNEL_NOT_FOUND" ||
    code === "KERNEL_BINARY_MISSING"
  );
}

/**
 * Extracts structured missing-kernel metadata from an IPC error payload, or
 * returns `null` when the error is not a missing-kernel failure.
 */
export function resolveMissingKernelContext(
  err: unknown,
  fallbackEngine: EngineKind = "camoufox"
): ResolvedMissingKernel | null {
  if (!isKernelMissingError(err)) {
    return null;
  }

  const normalized = normalizeToCfmAppError(err);
  if (!isMissingKernelErrorCode(normalized.code)) {
    return null;
  }

  const rawEngine = normalized.params.engine;
  const engine: EngineKind =
    rawEngine === "chromium"
      ? "chromium"
      : rawEngine === "camoufox"
        ? "camoufox"
        : fallbackEngine;

  const rawVersion = normalized.params.version;
  const missingVersion =
    typeof rawVersion === "string" && rawVersion.trim().length > 0
      ? rawVersion.trim()
      : null;

  return {
    engine,
    errorCode: normalized.code,
    missingVersion,
  };
}

import type { TFunction } from "i18next";
import type { AppError, ErrorCode } from "./bindings";

export type IpcResult<T, E = AppError> =
  | { status: "ok"; data: T }
  | { status: "error"; error: E };

export const ALL_ERROR_CODES = [
  "INTERNAL_ERROR",
  "VALIDATION_FAILED",
  "DUPLICATE_NAME",
  "IO_ERROR",
  "NETWORK_ERROR",
  "DATA_ROOT_UNWRITABLE",
  "DATABASE_ERROR",
  "DATABASE_MIGRATION_FAILED",
  "BACKUP_FAILED",
  "VAULT_LOCKED",
  "INVALID_MASTER_PASSWORD",
  "WEAK_MASTER_PASSWORD",
  "KEYSTORE_UNAVAILABLE",
  "VAULT_CORRUPTED",
  "DECRYPTION_FAILED",
  "INVALID_TOTP_SECRET",
  "PROFILE_NOT_FOUND",
  "PROFILE_ALREADY_RUNNING",
  "PROFILE_NOT_RUNNING",
  "PROFILE_IN_TRASH",
  "PROFILE_MUST_BE_IDLE_FOR_COOKIES",
  "GROUP_NOT_FOUND",
  "TAG_NOT_FOUND",
  "ACCOUNT_NOT_FOUND",
  "PROXY_NOT_FOUND",
  "INVALID_PROXY_FORMAT",
  "PROXY_UNREACHABLE",
  "PROXY_AUTH_FAILED",
  "PROXY_REQUIRED_IN_STRICT_MODE",
  "PROXY_BRIDGE_BIND_FAILED",
  "GEO_IP_LOOKUP_FAILED",
  "TIMEZONE_MISMATCH",
  "LOCALE_REGION_MISMATCH",
  "PRESET_NOT_FOUND",
  "INVALID_FINGERPRINT_OVERRIDE",
  "CONFIG_SERIALIZATION_FAILED",
  "KERNEL_NOT_INSTALLED",
  "KERNEL_NOT_FOUND",
  "KERNEL_BINARY_MISSING",
  "KERNEL_IN_USE",
  "KERNEL_RELEASE_FETCH_FAILED",
  "KERNEL_CHECKSUM_MISMATCH",
  "INVALID_KERNEL_ARCHIVE",
  "DOWNLOAD_CANCELLED",
  "PROCESS_SPAWN_FAILED",
  "PROCESS_CRASHED",
  "INVALID_COOKIE_FORMAT",
  "COOKIE_DATABASE_ERROR",
  "EXTENSION_NOT_FOUND",
  "INVALID_ADDON_MANIFEST",
  "ZIP_SLIP_DETECTED",
  "ARCHIVE_INVALID_FORMAT",
  "ARCHIVE_PASSWORD_REQUIRED",
  "ARCHIVE_DECRYPTION_FAILED",
  "CAPABILITY_NOT_AVAILABLE",
] as const satisfies readonly ErrorCode[];

export const ERROR_CODE_SET: ReadonlySet<string> = new Set(ALL_ERROR_CODES);

export const FORCE_IGNORABLE_PREFLIGHT_CODES: ReadonlySet<ErrorCode> = new Set([
  "PROXY_REQUIRED_IN_STRICT_MODE",
  "PROXY_UNREACHABLE",
  "GEO_IP_LOOKUP_FAILED",
  "TIMEZONE_MISMATCH",
  "LOCALE_REGION_MISMATCH",
]);

export const HARD_PREFLIGHT_CODES: ReadonlySet<ErrorCode> = new Set([
  "PROXY_AUTH_FAILED",
  "INVALID_FINGERPRINT_OVERRIDE",
]);

function safeStringifyDetail(value: unknown): string {
  if (value === null || value === undefined) {
    return "unknown";
  }
  if (typeof value === "string") {
    return value;
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? String(value) : "unknown";
  }
  if (typeof value === "boolean") {
    return String(value);
  }
  if (value instanceof Error) {
    return value.message || value.name || "unknown";
  }
  if (typeof value === "object") {
    try {
      const maybeMessage = (value as Record<string, unknown>).message;
      if (typeof maybeMessage === "string" && maybeMessage.trim().length > 0) {
        return maybeMessage;
      }
    } catch {
      // Ignore throwing property getters.
    }
    try {
      const serialized = JSON.stringify(value);
      if (serialized && serialized !== "{}") {
        return serialized;
      }
    } catch {
      // Circular reference or throwing toJSON.
    }
    return "unknown";
  }
  try {
    return String(value);
  } catch {
    return "unknown";
  }
}

function sanitizeParams(
  raw: Record<string, unknown> | undefined | null
): Record<string, string> {
  if (!raw || typeof raw !== "object") {
    return {};
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (v !== undefined && v !== null) {
      out[k] = safeStringifyDetail(v);
    }
  }
  return out;
}

function parseAppErrorFromJsonMessage(message: string): AppError | null {
  const trimmed = message.trim();
  if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
    return null;
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (isAppErrorPayload(parsed)) {
      return parsed;
    }
  } catch {
    // Fall through when message is not a serialized AppError payload.
  }
  return null;
}

export class CfmAppError extends Error {
  public readonly code: ErrorCode;
  public readonly params: Readonly<Record<string, string>>;

  constructor(code: ErrorCode, params: Record<string, string> = {}) {
    // Store only the machine-readable code; never serialize raw secrets into Error.message.
    super(code);
    this.name = "CfmAppError";
    this.code = code;
    this.params = Object.freeze({ ...params });
  }

  toAppError(): AppError {
    return {
      code: this.code,
      params: { ...this.params },
    };
  }
}

export function isErrorCode(value: unknown): value is ErrorCode {
  return typeof value === "string" && ERROR_CODE_SET.has(value);
}

export function isAppErrorPayload(value: unknown): value is AppError {
  if (!value || typeof value !== "object") {
    return false;
  }
  const candidate = value as Record<string, unknown>;
  if (!isErrorCode(candidate.code)) {
    return false;
  }
  if (
    candidate.params !== undefined &&
    candidate.params !== null &&
    (typeof candidate.params !== "object" || Array.isArray(candidate.params))
  ) {
    return false;
  }
  return true;
}

export function normalizeToCfmAppError(err: unknown): CfmAppError {
  if (err instanceof CfmAppError) {
    return err;
  }

  if (isAppErrorPayload(err)) {
    return new CfmAppError(
      err.code,
      sanitizeParams(err.params as Record<string, unknown> | undefined)
    );
  }

  if (err && typeof err === "object") {
    const obj = err as Record<string, unknown>;
    if (obj.status === "error" && isAppErrorPayload(obj.error)) {
      return new CfmAppError(
        obj.error.code,
        sanitizeParams(obj.error.params as Record<string, unknown> | undefined)
      );
    }
    if (isAppErrorPayload(obj.error)) {
      return new CfmAppError(
        obj.error.code,
        sanitizeParams(obj.error.params as Record<string, unknown> | undefined)
      );
    }
  }

  if (err instanceof Error) {
    const parsed = parseAppErrorFromJsonMessage(err.message);
    if (parsed) {
      return new CfmAppError(
        parsed.code,
        sanitizeParams(parsed.params as Record<string, unknown> | undefined)
      );
    }
    return new CfmAppError("INTERNAL_ERROR", {
      detail: err.message || err.name || "unknown",
    });
  }

  return new CfmAppError("INTERNAL_ERROR", {
    detail: safeStringifyDetail(err),
  });
}

function extractErrorCode(err: unknown): ErrorCode | null {
  if (err instanceof CfmAppError) {
    return err.code;
  }
  if (isAppErrorPayload(err)) {
    return err.code;
  }
  if (err && typeof err === "object") {
    const nested = (err as Record<string, unknown>).error;
    if (isAppErrorPayload(nested)) {
      return nested.code;
    }
  }
  if (err instanceof Error) {
    const parsed = parseAppErrorFromJsonMessage(err.message);
    if (parsed) {
      return parsed.code;
    }
  }
  return null;
}

export function isVaultLockedError(err: unknown): boolean {
  return extractErrorCode(err) === "VAULT_LOCKED";
}

export function isPreflightError(err: unknown): boolean {
  const code = extractErrorCode(err);
  if (!code) return false;
  return (
    FORCE_IGNORABLE_PREFLIGHT_CODES.has(code) || HARD_PREFLIGHT_CODES.has(code)
  );
}

export function canForceIgnoreError(err: unknown): boolean {
  const code = extractErrorCode(err);
  return code !== null && FORCE_IGNORABLE_PREFLIGHT_CODES.has(code);
}

export function isKernelMissingError(err: unknown): boolean {
  const code = extractErrorCode(err);
  return (
    code === "KERNEL_NOT_INSTALLED" ||
    code === "KERNEL_NOT_FOUND" ||
    code === "KERNEL_BINARY_MISSING"
  );
}

export function isArchivePasswordError(err: unknown): boolean {
  const code = extractErrorCode(err);
  return (
    code === "ARCHIVE_PASSWORD_REQUIRED" ||
    code === "ARCHIVE_DECRYPTION_FAILED"
  );
}

export function isNotInTrashError(err: unknown): boolean {
  const normalized = normalizeToCfmAppError(err);
  return (
    normalized.code === "VALIDATION_FAILED" &&
    normalized.params.reason === "not_in_trash"
  );
}

export function isProfileNotFoundError(err: unknown): boolean {
  return extractErrorCode(err) === "PROFILE_NOT_FOUND";
}

const UNRESOLVED_PLACEHOLDER_RE = /\{\{\s*[^}]+\s*\}\}/g;

/**
 * Formats any structured `AppError`, `CfmAppError`, or unknown rejection into a
 * localized, actionable message with zero leftover `{{param}}` placeholders.
 */
export function formatAppError(
  t: TFunction,
  error: CfmAppError | AppError | unknown
): string {
  const normalized = normalizeToCfmAppError(error);
  if (normalized.code === "PROFILE_ALREADY_RUNNING" && normalized.params.reason === "external_running") {
    return t("profiles.externalRunningHint");
  }
  const engineParam =
    normalized.params.engine === "chromium" || normalized.params.engine === "camoufox"
      ? normalized.params.engine
      : null;
  let key = `errors.${normalized.code}`;
  if (normalized.code === "VALIDATION_FAILED") {
    if (normalized.params.reason === "not_in_trash") {
      key = "trash.notInTrashError";
    } else if (
      normalized.params.field === "vault" &&
      normalized.params.reason === "vault_changed_reopen"
    ) {
      key = "vault.changedReopen";
    }
  } else if (engineParam && normalized.code === "KERNEL_NOT_INSTALLED") {
    key = `engines.kernelNotInstalled.${engineParam}`;
  } else if (engineParam && normalized.code === "KERNEL_NOT_FOUND") {
    key = `engines.kernelNotFound.${engineParam}`;
  }
  const params: Record<string, string> = {
    detail: normalized.code,
    ...normalized.params,
  };

  let rendered = t(key, {
    replace: params,
    defaultValue: "",
  });

  if ((!rendered || rendered === key) && key !== `errors.${normalized.code}`) {
    rendered = t(`errors.${normalized.code}`, {
      replace: params,
      defaultValue: "",
    });
  }

  if (!rendered || rendered === key) {
    rendered = t("errors.INTERNAL_ERROR", {
      replace: { detail: normalized.params.detail ?? normalized.code },
      defaultValue: normalized.code,
    });
  }

  return rendered.replace(UNRESOLVED_PLACEHOLDER_RE, "—").trim();
}

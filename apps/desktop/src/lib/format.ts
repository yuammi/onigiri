import type { TargetOs } from "./bindings";

/**
 * Convert an ISO-3166 alpha-2 country code (e.g. "US", "DE") to a Unicode flag emoji.
 * Returns empty string for invalid/missing codes.
 */
export function countryCodeToFlag(iso2: string | null | undefined): string {
  if (!iso2) {
    return "";
  }
  const clean = iso2.trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(clean)) {
    return "";
  }
  const base = 0x1f1e6;
  return String.fromCodePoint(
    base + (clean.charCodeAt(0) - 65),
    base + (clean.charCodeAt(1) - 65)
  );
}

/**
 * Format byte sizes into human-readable units ("48.2 MB", "1.4 GB", etc.).
 */
export function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null || !Number.isFinite(bytes) || bytes < 0) {
    return "—";
  }
  if (bytes < 1024) {
    return `${Math.round(bytes)} B`;
  }
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024;
  let unitIdx = 0;
  while (value >= 1024 && unitIdx < units.length - 1) {
    value /= 1024;
    unitIdx += 1;
  }
  const decimals = value >= 100 ? 0 : value >= 10 ? 1 : 2;
  return `${value.toFixed(decimals)} ${units[unitIdx]}`;
}

/**
 * Format transfer speed in bytes/sec (e.g. "12.4 MB/s").
 */
export function formatSpeed(bps: number | null | undefined): string {
  if (bps == null || !Number.isFinite(bps) || bps <= 0) {
    return "0 B/s";
  }
  return `${formatBytes(bps)}/s`;
}

function toDate(isoOrEpoch: string | number | null | undefined): Date | null {
  if (isoOrEpoch == null) {
    return null;
  }
  if (typeof isoOrEpoch === "number") {
    if (!Number.isFinite(isoOrEpoch) || isoOrEpoch <= 0) {
      return null;
    }
    // Heuristic: values < 1e11 are Unix epoch seconds; >= 1e11 are milliseconds.
    const ms = isoOrEpoch < 1e11 ? isoOrEpoch * 1000 : isoOrEpoch;
    const date = new Date(ms);
    return Number.isNaN(date.getTime()) ? null : date;
  }
  const trimmed = isoOrEpoch.trim();
  if (!trimmed) {
    return null;
  }
  const date = new Date(trimmed);
  return Number.isNaN(date.getTime()) ? null : date;
}

export function formatDateTime(
  isoOrEpoch: string | number | null | undefined,
  locale?: string
): string {
  const date = toDate(isoOrEpoch);
  if (!date) {
    return "—";
  }
  try {
    return new Intl.DateTimeFormat(locale || undefined, {
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    }).format(date);
  } catch {
    return date.toISOString().slice(0, 16).replace("T", " ");
  }
}

/**
 * Format a compact local calendar date (`YYYY-MM-DD`) for tabular columns.
 * Returns `"—"` when missing or invalid.
 */
export function formatIsoDate(
  isoOrEpoch: string | number | null | undefined
): string {
  const date = toDate(isoOrEpoch);
  if (!date) {
    return "—";
  }
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, "0");
  const day = String(date.getDate()).padStart(2, "0");
  return `${year}-${month}-${day}`;
}

/**
 * Format a compact local timestamp (`YYYY-MM-DD HH:mm`) for narrow table columns
 * so both date and time remain readable without locale truncation.
 */
export function formatCompactDateTime(
  isoOrEpoch: string | number | null | undefined
): string {
  const date = toDate(isoOrEpoch);
  if (!date) {
    return "—";
  }
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, "0");
  const day = String(date.getDate()).padStart(2, "0");
  const hours = String(date.getHours()).padStart(2, "0");
  const minutes = String(date.getMinutes()).padStart(2, "0");
  return `${year}-${month}-${day} ${hours}:${minutes}`;
}

export function formatRelativeTime(
  isoOrEpoch: string | number | null | undefined,
  locale?: string
): string {
  const date = toDate(isoOrEpoch);
  if (!date) {
    return "—";
  }
  const diffSec = Math.round((date.getTime() - Date.now()) / 1000);
  const absSec = Math.abs(diffSec);

  try {
    const rtf = new Intl.RelativeTimeFormat(locale || undefined, {
      numeric: "auto",
      style: "short",
    });
    if (absSec < 60) {
      return rtf.format(diffSec, "second");
    }
    const diffMin = Math.round(diffSec / 60);
    if (Math.abs(diffMin) < 60) {
      return rtf.format(diffMin, "minute");
    }
    const diffHour = Math.round(diffSec / 3600);
    if (Math.abs(diffHour) < 24) {
      return rtf.format(diffHour, "hour");
    }
    const diffDay = Math.round(diffSec / 86400);
    return rtf.format(diffDay, "day");
  } catch {
    return formatDateTime(isoOrEpoch, locale);
  }
}

/**
 * Concise desktop OS label for the Profiles table `DEVICE` column.
 */
export function formatOsLabel(
  targetOs: TargetOs,
  deviceLabel?: string | null
): string {
  if (deviceLabel) {
    const lower = deviceLabel.toLowerCase();
    if (lower.includes("windows 11") || lower.includes("win 11")) {
      return "Win 11";
    }
    if (lower.includes("windows 10") || lower.includes("win 10")) {
      return "Win 10";
    }
    if (lower.includes("macos") || lower.includes("mac os")) {
      return "macOS";
    }
    if (lower.includes("linux") || lower.includes("ubuntu")) {
      return "Linux";
    }
  }

  switch (targetOs) {
    case "windows":
      return "Windows";
    case "macos":
      return "macOS";
    case "linux":
      return "Linux";
  }
}

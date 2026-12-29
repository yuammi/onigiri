/**
 * Format raw TOTP digits for scannable display:
 * - 6 digits -> "482 910"
 * - 8 digits -> "4829 1024"
 * - Other lengths -> chunked cleanly into groups of 3
 */
export function formatTotpCode(code: string): string {
  const digits = code.replace(/\s+/g, "");
  if (digits.length === 6) {
    return `${digits.slice(0, 3)} ${digits.slice(3)}`;
  }
  if (digits.length === 8) {
    return `${digits.slice(0, 4)} ${digits.slice(4)}`;
  }
  if (digits.length <= 3) {
    return digits;
  }
  return digits.replace(/(.{3})(?=.)/g, "$1 ");
}

/**
 * Compute remaining seconds in the current RFC 6238 TOTP window (1..period).
 */
export function computeRemainingSeconds(
  period: number,
  nowMs: number = Date.now()
): number {
  const safePeriod =
    Number.isFinite(period) && period >= 1 ? Math.floor(period) : 30;
  const safeNowMs =
    typeof nowMs === "number" && Number.isFinite(nowMs) ? nowMs : Date.now();
  const elapsedSeconds = Math.floor(safeNowMs / 1000);
  const mod = ((elapsedSeconds % safePeriod) + safePeriod) % safePeriod;
  return safePeriod - mod;
}

/**
 * Normalized [0, 1] progress ratio for circular SVG countdown rings.
 */
export function computeRingProgress(
  remainingSeconds: number,
  period: number
): number {
  const safePeriod = Number.isFinite(period) && period > 0 ? period : 30;
  const ratio = remainingSeconds / safePeriod;
  if (!Number.isFinite(ratio)) {
    return 0;
  }
  return Math.max(0, Math.min(1, ratio));
}

/**
 * Returns true when the current TOTP window is within the final 5 seconds.
 */
export function isTotpExpiringSoon(remainingSeconds: number): boolean {
  return remainingSeconds <= 5;
}

import { setCurrentWebviewZoom } from "./platform";

export const UI_SCALE_STORAGE_KEY = "cfm-ui-scale";

export const UI_SCALE_MIN = 0.75;
export const UI_SCALE_MAX = 2.0;
export const UI_SCALE_STEP = 0.01;
export const UI_SCALE_SHORTCUT_STEP = 0.05;

export const UI_SCALE_MIN_PERCENT = Math.round(UI_SCALE_MIN * 100);
export const UI_SCALE_MAX_PERCENT = Math.round(UI_SCALE_MAX * 100);

export const UI_SCALE_PRESETS = [0.9, 1.0, 1.1, 1.25, 1.5] as const;
export type UiScalePreset = (typeof UI_SCALE_PRESETS)[number];

/** Crisp default scale for standard 100% DPI desktop monitors. */
export const DEFAULT_UI_SCALE = 1.1;

/**
 * Clamps an arbitrary zoom factor into `[0.75, 2.00]` rounded to exact `1%`
 * integer steps (avoiding IEEE-754 decimal noise like `1.1400000000000001`).
 */
export function normalizeUiScale(value: unknown): number {
  const num =
    typeof value === "number"
      ? value
      : typeof value === "string"
        ? Number.parseFloat(value)
        : Number.NaN;

  if (!Number.isFinite(num)) {
    return DEFAULT_UI_SCALE;
  }

  const pct = Math.round(num * 100);
  const clampedPct = Math.min(
    UI_SCALE_MAX_PERCENT,
    Math.max(UI_SCALE_MIN_PERCENT, pct)
  );
  return clampedPct / 100;
}

export function getStoredUiScale(): number {
  if (typeof window === "undefined") {
    return DEFAULT_UI_SCALE;
  }
  try {
    const raw = window.localStorage.getItem(UI_SCALE_STORAGE_KEY);
    if (raw !== null) {
      return normalizeUiScale(raw);
    }
  } catch {
    // Ignore storage access errors in restricted environments.
  }
  return DEFAULT_UI_SCALE;
}

export function formatUiScalePercent(scale: number): string {
  return `${Math.round(normalizeUiScale(scale) * 100)}%`;
}

export function stepUiScale(
  current: number,
  direction: "in" | "out",
  step: number = UI_SCALE_SHORTCUT_STEP
): number {
  const currentPct = Math.round(normalizeUiScale(current) * 100);
  const stepPct = Math.max(1, Math.round(step * 100));
  const nextPct =
    direction === "in"
      ? Math.min(UI_SCALE_MAX_PERCENT, currentPct + stepPct)
      : Math.max(UI_SCALE_MIN_PERCENT, currentPct - stepPct);
  return nextPct / 100;
}

function canUseCssZoomFallback(): boolean {
  if (typeof document === "undefined" || typeof CSS === "undefined") {
    return false;
  }
  return typeof CSS.supports === "function" && CSS.supports("zoom", "1.1");
}

/**
 * Applies the UI DPI scale factor cleanly:
 * - In Tauri v2 desktop runtime: uses native `getCurrentWebview().setZoom(scale)`
 *   for true HiDPI sharpness and exact Radix portal coordinates.
 * - Falls back to CSS `zoom` only if running outside Tauri webview (or before a
 *   dev Rust binary rebuild grants `core:webview:allow-set-webview-zoom`).
 */
export async function applyUiScale(scale: number): Promise<number> {
  const normalized = normalizeUiScale(scale);

  if (typeof document !== "undefined") {
    document.documentElement.dataset.uiScale = String(normalized);
  }

  if (typeof window !== "undefined") {
    try {
      window.localStorage.setItem(UI_SCALE_STORAGE_KEY, String(normalized));
    } catch {
      // Ignore storage access errors in restricted environments.
    }
  }

  const appliedNative = await setCurrentWebviewZoom(normalized);
  if (typeof document !== "undefined") {
    const rootStyle = document.documentElement.style as CSSStyleDeclaration & {
      zoom?: string;
    };
    if (appliedNative) {
      rootStyle.zoom = "";
    } else if (canUseCssZoomFallback()) {
      rootStyle.zoom = normalized === 1 ? "" : String(normalized);
    }
    rootStyle.setProperty("--cfm-css-zoom", rootStyle.zoom || "1");
  }

  return normalized;
}

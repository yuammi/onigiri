import type { AppTheme } from "./bindings";
import { setCurrentWindowTheme } from "./platform";

export const THEME_STORAGE_KEY = "cfm-theme";
export const THEME_PRESET_STORAGE_KEY = "cfm-theme-preset";

export type EffectiveTheme = "light" | "dark";

export type ThemePresetId =
  | "default"
  | "paper-stone"
  | "github-light"
  | "catppuccin-latte"
  | "rose-pine-dawn"
  | "pitch-mono"
  | "tokyo-night"
  | "catppuccin-mocha"
  | "nord"
  | "rose-pine"
  | "gruvbox-dark"
  | "github-dark";

export interface ThemePaletteTokens {
  bgCanvas: string;
  bgSurface: string;
  textPrimary: string;
  textSecondary: string;
  textMuted: string;
  ctaBg: string;
  ctaText: string;
  accent: string;
  statusOk: string;
  statusWarn: string;
  statusDanger: string;
  statusIdle: string;
  borderHairline: string;
  borderStrong: string;
}

export interface ThemePresetDefinition {
  id: Exclude<ThemePresetId, "default">;
  name: string;
  mode: EffectiveTheme;
  palette: ThemePaletteTokens;
}

export const DEFAULT_LIGHT_PALETTE: ThemePaletteTokens = {
  bgCanvas: "#FBF7F3",
  bgSurface: "#FFFCF8",
  textPrimary: "#251B15",
  textSecondary: "#554942",
  textMuted: "#78695F",
  ctaBg: "#301F16",
  ctaText: "#FFFFFF",
  accent: "#301F16",
  statusOk: "#15803D",
  statusWarn: "#B45309",
  statusDanger: "#DC2626",
  statusIdle: "#A49990",
  borderHairline: "rgba(73, 42, 16, 0.08)",
  borderStrong: "rgba(73, 42, 16, 0.16)",
};

export const DEFAULT_DARK_PALETTE: ThemePaletteTokens = {
  bgCanvas: "#1E1B1C",
  bgSurface: "#292526",
  textPrimary: "#FBF1E8",
  textSecondary: "#D6C9BF",
  textMuted: "#AFA198",
  ctaBg: "#F7EDE2",
  ctaText: "#211915",
  accent: "#F7EDE2",
  statusOk: "#4ADE80",
  statusWarn: "#FBBF24",
  statusDanger: "#F87171",
  statusIdle: "#756B65",
  borderHairline: "rgba(255, 255, 255, 0.08)",
  borderStrong: "rgba(255, 255, 255, 0.15)",
};

/**
 * Curated offline theme presets (open community palettes) rendered with
 * automatic WCAG 4.5:1 readable text color derivation and oklab foreground tints.
 */
export const THEME_PRESETS: readonly ThemePresetDefinition[] = [
  {
    id: "paper-stone",
    name: "Warm Paper",
    mode: "light",
    palette: {
      bgCanvas: "#FAF9F5",
      bgSurface: "#FFFFFF",
      textPrimary: "#1F1D1A",
      textSecondary: "#57524A",
      textMuted: "#766F64",
      ctaBg: "#221F1B",
      ctaText: "#FAF9F5",
      accent: "#221F1B",
      statusOk: "#2E6F4E",
      statusWarn: "#A16207",
      statusDanger: "#B91C1C",
      statusIdle: "#A19A8E",
      borderHairline: "rgba(31, 29, 26, 0.09)",
      borderStrong: "rgba(31, 29, 26, 0.17)",
    },
  },
  {
    id: "github-light",
    name: "GitHub Light",
    mode: "light",
    palette: {
      bgCanvas: "#FFFFFF",
      bgSurface: "#FFFFFF",
      textPrimary: "#1F2328",
      textSecondary: "#59636E",
      textMuted: "#6E7781",
      ctaBg: "#0969DA",
      ctaText: "#FFFFFF",
      accent: "#0969DA",
      statusOk: "#1A7F37",
      statusWarn: "#9A6700",
      statusDanger: "#CF222E",
      statusIdle: "#8C959F",
      borderHairline: "#D8DEE4",
      borderStrong: "#BCC5CF",
    },
  },
  {
    id: "catppuccin-latte",
    name: "Catppuccin Latte",
    mode: "light",
    palette: {
      bgCanvas: "#EFF1F5",
      bgSurface: "#F8F9FB",
      textPrimary: "#4C4F69",
      textSecondary: "#5C5F77",
      textMuted: "#6C6F85",
      ctaBg: "#8839EF",
      ctaText: "#FFFFFF",
      accent: "#8839EF",
      statusOk: "#40A02B",
      statusWarn: "#DF8E1D",
      statusDanger: "#D20F39",
      statusIdle: "#9CA0B0",
      borderHairline: "rgba(76, 79, 105, 0.12)",
      borderStrong: "rgba(76, 79, 105, 0.22)",
    },
  },
  {
    id: "rose-pine-dawn",
    name: "Rosé Pine Dawn",
    mode: "light",
    palette: {
      bgCanvas: "#FAF4ED",
      bgSurface: "#FFFAF3",
      textPrimary: "#575279",
      textSecondary: "#6E6A86",
      textMuted: "#797593",
      ctaBg: "#907AA9",
      ctaText: "#FAF4ED",
      accent: "#B4637A",
      statusOk: "#286983",
      statusWarn: "#EA9D34",
      statusDanger: "#B4637A",
      statusIdle: "#9893A5",
      borderHairline: "rgba(87, 82, 121, 0.12)",
      borderStrong: "rgba(87, 82, 121, 0.22)",
    },
  },
  {
    id: "pitch-mono",
    name: "Pure Void",
    mode: "dark",
    palette: {
      bgCanvas: "#0B0B0D",
      bgSurface: "#121215",
      textPrimary: "#FAFAFA",
      textSecondary: "#A3A3A3",
      textMuted: "#787878",
      ctaBg: "#FFFFFF",
      ctaText: "#050506",
      accent: "#FFFFFF",
      statusOk: "#61C554",
      statusWarn: "#F4BE4F",
      statusDanger: "#EC6A5E",
      statusIdle: "#4A4A4A",
      borderHairline: "rgba(255, 255, 255, 0.07)",
      borderStrong: "rgba(255, 255, 255, 0.14)",
    },
  },
  {
    id: "tokyo-night",
    name: "Tokyo Night",
    mode: "dark",
    palette: {
      bgCanvas: "#1A1B26",
      bgSurface: "#222436",
      textPrimary: "#C0CAF5",
      textSecondary: "#A9B1D6",
      textMuted: "#737AA2",
      ctaBg: "#7AA2F7",
      ctaText: "#16161E",
      accent: "#7AA2F7",
      statusOk: "#9ECE6A",
      statusWarn: "#E0AF68",
      statusDanger: "#F7768E",
      statusIdle: "#565F89",
      borderHairline: "rgba(192, 202, 245, 0.09)",
      borderStrong: "rgba(192, 202, 245, 0.18)",
    },
  },
  {
    id: "catppuccin-mocha",
    name: "Catppuccin Mocha",
    mode: "dark",
    palette: {
      bgCanvas: "#1E1E2E",
      bgSurface: "#262639",
      textPrimary: "#CDD6F4",
      textSecondary: "#BAC2DE",
      textMuted: "#9399B2",
      ctaBg: "#CBA6F7",
      ctaText: "#181825",
      accent: "#CBA6F7",
      statusOk: "#A6E3A1",
      statusWarn: "#F9E2AF",
      statusDanger: "#F38BA8",
      statusIdle: "#6C7086",
      borderHairline: "rgba(205, 214, 244, 0.09)",
      borderStrong: "rgba(205, 214, 244, 0.18)",
    },
  },
  {
    id: "nord",
    name: "Nord",
    mode: "dark",
    palette: {
      bgCanvas: "#2E3440",
      bgSurface: "#363D4B",
      textPrimary: "#ECEFF4",
      textSecondary: "#D8DEE9",
      textMuted: "#9AA5B8",
      ctaBg: "#88C0D0",
      ctaText: "#232831",
      accent: "#88C0D0",
      statusOk: "#A3BE8C",
      statusWarn: "#EBCB8B",
      statusDanger: "#BF616A",
      statusIdle: "#616E88",
      borderHairline: "rgba(236, 239, 244, 0.09)",
      borderStrong: "rgba(236, 239, 244, 0.18)",
    },
  },
  {
    id: "rose-pine",
    name: "Rosé Pine",
    mode: "dark",
    palette: {
      bgCanvas: "#191724",
      bgSurface: "#211F30",
      textPrimary: "#E0DEF4",
      textSecondary: "#B7B3D0",
      textMuted: "#908CAA",
      ctaBg: "#C4A7E7",
      ctaText: "#141220",
      accent: "#EBBCBA",
      statusOk: "#9CCFD8",
      statusWarn: "#F6C177",
      statusDanger: "#EB6F92",
      statusIdle: "#6E6A86",
      borderHairline: "rgba(224, 222, 244, 0.09)",
      borderStrong: "rgba(224, 222, 244, 0.18)",
    },
  },
  {
    id: "gruvbox-dark",
    name: "Gruvbox Dark",
    mode: "dark",
    palette: {
      bgCanvas: "#282828",
      bgSurface: "#32302F",
      textPrimary: "#EBDBB2",
      textSecondary: "#D5C4A1",
      textMuted: "#A89984",
      ctaBg: "#D79921",
      ctaText: "#1D2021",
      accent: "#FABD2F",
      statusOk: "#B8BB26",
      statusWarn: "#FABD2F",
      statusDanger: "#FB4934",
      statusIdle: "#7C6F64",
      borderHairline: "rgba(235, 219, 178, 0.1)",
      borderStrong: "rgba(235, 219, 178, 0.2)",
    },
  },
  {
    id: "github-dark",
    name: "GitHub Dark",
    mode: "dark",
    palette: {
      bgCanvas: "#0D1117",
      bgSurface: "#161B22",
      textPrimary: "#F0F6FC",
      textSecondary: "#B1BAC4",
      textMuted: "#8B949E",
      ctaBg: "#58A6FF",
      ctaText: "#0D1117",
      accent: "#58A6FF",
      statusOk: "#3FB950",
      statusWarn: "#D29922",
      statusDanger: "#F85149",
      statusIdle: "#6E7681",
      borderHairline: "rgba(240, 246, 252, 0.1)",
      borderStrong: "rgba(240, 246, 252, 0.2)",
    },
  },
] as const;

const PRESET_OVERRIDE_KEYS = [
  "--bg-canvas",
  "--bg-surface",
  "--bg-surface-subtle",
  "--bg-surface-hover",
  "--bg-surface-active",
  "--text-primary",
  "--text-secondary",
  "--text-muted",
  "--cta-primary-bg",
  "--cta-primary-hover",
  "--cta-primary-text",
  "--accent",
  "--accent-hover",
  "--accent-subtle",
  "--accent-text",
  "--status-ok",
  "--status-ok-bg",
  "--status-ok-border",
  "--status-warn",
  "--status-warn-bg",
  "--status-warn-border",
  "--status-danger",
  "--status-danger-bg",
  "--status-danger-border",
  "--status-idle",
  "--border-hairline",
  "--border-strong",
  "--focus-ring",
] as const;

interface Rgb {
  r: number;
  g: number;
  b: number;
}

function parseHexColor(hex: string): Rgb | null {
  const cleaned = hex.trim().replace(/^#/, "");
  if (cleaned.length === 3) {
    return {
      r: Number.parseInt(cleaned[0] + cleaned[0], 16),
      g: Number.parseInt(cleaned[1] + cleaned[1], 16),
      b: Number.parseInt(cleaned[2] + cleaned[2], 16),
    };
  }
  if (cleaned.length === 6) {
    return {
      r: Number.parseInt(cleaned.slice(0, 2), 16),
      g: Number.parseInt(cleaned.slice(2, 4), 16),
      b: Number.parseInt(cleaned.slice(4, 6), 16),
    };
  }
  return null;
}

function toHex({ r, g, b }: Rgb): string {
  const ch = (v: number) =>
    Math.round(Math.min(255, Math.max(0, v)))
      .toString(16)
      .padStart(2, "0");
  return `#${ch(r)}${ch(g)}${ch(b)}`;
}

function relativeLuminance({ r, g, b }: Rgb): number {
  const lin = [r, g, b].map((c) => {
    const s = c / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2];
}

export function contrastRatioHex(fgHex: string, bgHex: string): number {
  const fg = parseHexColor(fgHex);
  const bg = parseHexColor(bgHex);
  if (!fg || !bg) return 1;
  const l1 = relativeLuminance(fg);
  const l2 = relativeLuminance(bg);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

/**
 * Gently pulls a semantic foreground hex toward black or white until it meets
 * the WCAG minimum contrast ratio (default 4.5:1) against the active canvas.
 */
export function ensureReadableColor(
  fgHex: string,
  bgHex: string,
  minContrast = 4.5,
  fallback = fgHex
): string {
  const fg = parseHexColor(fgHex);
  const bg = parseHexColor(bgHex);
  if (!fg || !bg) return fallback;
  const target = minContrast + 0.05;
  if (contrastRatioHex(fgHex, bgHex) >= target) return fgHex;

  const bgLum = relativeLuminance(bg);
  const goal: Rgb = bgLum > 0.35 ? { r: 12, g: 14, b: 18 } : { r: 248, g: 249, b: 252 };

  for (let step = 1; step <= 40; step += 1) {
    const t = step / 40;
    const candidate = toHex({
      r: fg.r + (goal.r - fg.r) * t,
      g: fg.g + (goal.g - fg.g) * t,
      b: fg.b + (goal.b - fg.b) * t,
    });
    if (contrastRatioHex(candidate, bgHex) >= target) {
      return candidate;
    }
  }
  return fallback;
}

function rgbaFromHex(hex: string, alpha: number): string {
  const rgb = parseHexColor(hex);
  if (!rgb) return hex;
  return `rgba(${rgb.r}, ${rgb.g}, ${rgb.b}, ${alpha})`;
}

export function isAppTheme(value: unknown): value is AppTheme {
  return value === "system" || value === "light" || value === "dark";
}

export function isThemePresetId(value: unknown): value is ThemePresetId {
  if (value === "default") return true;
  return THEME_PRESETS.some((preset) => preset.id === value);
}

export function getThemePreset(
  id: ThemePresetId
): ThemePresetDefinition | undefined {
  if (id === "default") return undefined;
  return THEME_PRESETS.find((preset) => preset.id === id);
}

function getSystemTheme(): EffectiveTheme {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return "light";
  }
  return window.matchMedia("(prefers-color-scheme: dark)").matches
    ? "dark"
    : "light";
}

export function resolveEffectiveTheme(
  pref: AppTheme,
  presetId: ThemePresetId = "default"
): EffectiveTheme {
  const preset = getThemePreset(presetId);
  if (preset) {
    return preset.mode;
  }
  if (pref === "light" || pref === "dark") {
    return pref;
  }
  return getSystemTheme();
}

export function getStoredTheme(): AppTheme {
  if (typeof window === "undefined") {
    return "system";
  }
  try {
    const raw = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (isAppTheme(raw)) {
      return raw;
    }
  } catch {
    // Ignore storage access errors in restricted environments.
  }
  return "system";
}

export function getStoredThemePreset(): ThemePresetId {
  if (typeof window === "undefined") {
    return "default";
  }
  try {
    const raw = window.localStorage.getItem(THEME_PRESET_STORAGE_KEY);
    if (isThemePresetId(raw)) {
      return raw;
    }
  } catch {
    // Ignore storage access errors in restricted environments.
  }
  return "default";
}

function isWebKitGtk(): boolean {
  if (typeof navigator === "undefined") return false;
  const ua = navigator.userAgent;
  return /\b(?:X11|Linux)\b/.test(ua) && ua.includes("AppleWebKit") && !ua.includes("Chrome/");
}

let revealing = false;
let pendingReveal: (() => void) | undefined;
let themeRevision = 0;

// Skip snapshots on older Linux WebKitGTK builds where they can crash.
export function withThemeTransition(mutate: () => void): void {
  if (typeof document === "undefined") {
    mutate();
    return;
  }
  const prefersReduced =
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const root = document.documentElement;
  function finish() {
    revealing = false;
    delete root.dataset.themeReveal;
    root.style.removeProperty("--theme-origin");
    root.style.removeProperty("--theme-radius");
    const next = pendingReveal;
    pendingReveal = undefined;
    next?.();
  }
  if (prefersReduced || isWebKitGtk() || !document.startViewTransition) {
    mutate();
    return;
  }

  const source = document.activeElement?.closest("button, [role=radio]");
  if (source) {
    const rect = source.getBoundingClientRect();
    const x = rect.left + rect.width / 2;
    const y = rect.top + rect.height / 2;
    const r = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
    root.style.setProperty("--theme-origin", `${x}px ${y}px`);
    root.style.setProperty("--theme-radius", `${Math.ceil(r)}px`);
    root.dataset.themeReveal = "";
  }
  try {
    revealing = true;
    const transition = document.startViewTransition(mutate);
    // A hidden webview can skip the snapshot.
    void transition.ready.catch(() => {});
    void transition.finished.then(finish, finish);
  } catch {
    finish();
    mutate();
  }
}

function clearPresetOverrides(root: HTMLElement): void {
  for (const key of PRESET_OVERRIDE_KEYS) {
    root.style.removeProperty(key);
  }
}

function applyPresetOverrides(
  root: HTMLElement,
  preset: ThemePresetDefinition
): void {
  const p = preset.palette;
  const isDark = preset.mode === "dark";
  const okText = ensureReadableColor(p.statusOk, p.bgCanvas, 4.5, p.textPrimary);
  const warnText = ensureReadableColor(p.statusWarn, p.bgCanvas, 4.5, p.textPrimary);
  const dangerText = ensureReadableColor(p.statusDanger, p.bgCanvas, 4.5, p.textPrimary);
  const accentText = ensureReadableColor(p.accent, p.bgCanvas, 4.5, p.textPrimary);

  const vars: Record<(typeof PRESET_OVERRIDE_KEYS)[number], string> = {
    "--bg-canvas": p.bgCanvas,
    "--bg-surface": p.bgSurface,
    "--bg-surface-subtle": `color-mix(in oklab, ${p.textPrimary} ${isDark ? "5%" : "4%"}, ${p.bgCanvas})`,
    "--bg-surface-hover": `color-mix(in oklab, ${p.textPrimary} ${isDark ? "8.5%" : "6.5%"}, ${p.bgCanvas})`,
    "--bg-surface-active": `color-mix(in oklab, ${p.textPrimary} ${isDark ? "12.5%" : "10%"}, ${p.bgCanvas})`,
    "--text-primary": p.textPrimary,
    "--text-secondary": p.textSecondary,
    "--text-muted": p.textMuted,
    "--cta-primary-bg": p.ctaBg,
    "--cta-primary-hover": `color-mix(in oklab, ${p.ctaBg} 88%, ${isDark ? "#000000" : "#FFFFFF"})`,
    "--cta-primary-text": p.ctaText,
    "--accent": p.accent,
    "--accent-hover": `color-mix(in oklab, ${p.accent} 86%, ${isDark ? "#000000" : "#FFFFFF"})`,
    "--accent-subtle": rgbaFromHex(p.accent, isDark ? 0.16 : 0.1),
    "--accent-text": accentText,
    "--status-ok": okText,
    "--status-ok-bg": rgbaFromHex(p.statusOk, isDark ? 0.14 : 0.1),
    "--status-ok-border": rgbaFromHex(p.statusOk, isDark ? 0.28 : 0.24),
    "--status-warn": warnText,
    "--status-warn-bg": rgbaFromHex(p.statusWarn, isDark ? 0.14 : 0.11),
    "--status-warn-border": rgbaFromHex(p.statusWarn, isDark ? 0.28 : 0.28),
    "--status-danger": dangerText,
    "--status-danger-bg": rgbaFromHex(p.statusDanger, isDark ? 0.14 : 0.09),
    "--status-danger-border": rgbaFromHex(p.statusDanger, isDark ? 0.28 : 0.24),
    "--status-idle": p.statusIdle,
    "--border-hairline": p.borderHairline,
    "--border-strong": p.borderStrong,
    "--focus-ring": `0 0 0 2px ${p.bgCanvas}, 0 0 0 3.5px ${rgbaFromHex(p.accent, 0.55)}`,
  };

  for (const [key, value] of Object.entries(vars)) {
    root.style.setProperty(key, value);
  }
}

export function applyThemeToDocument(
  pref: AppTheme,
  presetId: ThemePresetId = getStoredThemePreset(),
  options?: { animate?: boolean }
): EffectiveTheme {
  const preset = getThemePreset(presetId);
  const effective = resolveEffectiveTheme(pref, presetId);

  const revision = ++themeRevision;
  const mutate = () => {
    if (typeof document !== "undefined" && revision === themeRevision) {
      const root = document.documentElement;
      root.dataset.theme = effective;
      root.dataset.themePreset = preset ? preset.id : "default";
      root.classList.toggle("dark", effective === "dark");
      root.style.colorScheme = effective;
      if (preset) {
        applyPresetOverrides(root, preset);
      } else {
        clearPresetOverrides(root);
      }
    }
  };

  // Keep at most one snapshot. Rapid clicks replace the queued target so
  // we never flash an intermediate theme or commit a stale preference.
  pendingReveal = undefined;
  if (options?.animate && revealing) {
    pendingReveal = () => {
      const { theme, themePreset } = document.documentElement.dataset;
      if (theme !== effective || themePreset !== (preset?.id ?? "default")) {
        withThemeTransition(mutate);
      }
    };
  } else if (options?.animate) {
    withThemeTransition(mutate);
  } else {
    mutate();
  }

  if (typeof window !== "undefined") {
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, pref);
      window.localStorage.setItem(
        THEME_PRESET_STORAGE_KEY,
        preset ? preset.id : "default"
      );
    } catch {
      // Ignore storage access errors in restricted environments.
    }
  }

  void setCurrentWindowTheme(effective);

  return effective;
}

export function subscribeSystemTheme(
  cb: (effective: EffectiveTheme) => void
): () => void {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return () => {};
  }

  const mediaQuery = window.matchMedia("(prefers-color-scheme: dark)");
  const handler = (event: MediaQueryListEvent) => {
    cb(event.matches ? "dark" : "light");
  };

  if (typeof mediaQuery.addEventListener === "function") {
    mediaQuery.addEventListener("change", handler);
    return () => mediaQuery.removeEventListener("change", handler);
  }

  if (typeof mediaQuery.addListener === "function") {
    mediaQuery.addListener(handler);
    return () => mediaQuery.removeListener(handler);
  }

  return () => {};
}

export function nextThemePreference(current: AppTheme): AppTheme {
  switch (current) {
    case "light":
      return "dark";
    case "dark":
      return "system";
    case "system":
      return "light";
  }
}

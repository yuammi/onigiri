import fs from "node:fs";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import i18n, { changeAppLanguage } from "@/i18n";
import { api, unwrapIpc } from "@/lib/api";
import {
  DEFAULT_AVATAR_SHAPE,
  DEFAULT_AVATAR_STYLE,
  extractFirstEmojiToken,
  FLUENT_EMOJIS,
  GENERIC_ICONS,
  parseAvatarIconToken,
  PLATFORM_ICONS,
  resolveFluentEmojiUrl,
} from "@/lib/avatarCatalog";
import { commands, type RemoteKernelRelease } from "@/lib/bindings";
import {
  canForceIgnoreError,
  CfmAppError,
  formatAppError,
  isArchivePasswordError,
  isKernelMissingError,
  isPreflightError,
  isVaultLockedError,
  normalizeToCfmAppError,
} from "@/lib/errors";
import {
  countryCodeToFlag,
  formatBytes,
  formatCompactDateTime,
  formatIsoDate,
  formatSpeed,
} from "@/lib/format";
import {
  groupRemoteKernelReleases,
  resolveMissingKernelContext,
} from "@/lib/kernelReleases";
import { NAV_ORDER, tabDirection } from "@/lib/motion";
import {
  formatShortcutKeys,
  formatShortcutLabel,
  matchesShortcut,
  nextProfileName,
  SHORTCUTS,
} from "@/lib/shortcuts";
import {
  applyThemeToDocument,
  contrastRatioHex,
  DEFAULT_DARK_PALETTE,
  ensureReadableColor,
  getStoredTheme,
  getStoredThemePreset,
  nextThemePreference,
  resolveEffectiveTheme,
  THEME_PRESET_STORAGE_KEY,
  THEME_PRESETS,
  THEME_STORAGE_KEY,
} from "@/lib/theme";
import {
  computeRemainingSeconds,
  computeRingProgress,
  formatTotpCode,
  isTotpExpiringSoon,
} from "@/lib/totp";
import {
  applyUiScale,
  DEFAULT_UI_SCALE,
  formatUiScalePercent,
  getStoredUiScale,
  normalizeUiScale,
  stepUiScale,
  UI_SCALE_STORAGE_KEY,
} from "@/lib/uiScale";
import {
  AVATAR_SHAPE_STORAGE_KEY,
  AVATAR_STYLE_STORAGE_KEY,
  useUiStore,
} from "@/stores/uiStore";

function stubPrefersDark(matches: boolean) {
  Object.defineProperty(window, "matchMedia", {
    writable: true,
    configurable: true,
    value: (query: string): MediaQueryList => ({
      matches: query === "(prefers-color-scheme: dark)" ? matches : false,
      media: query,
      onchange: null,
      addListener: () => {},
      removeListener: () => {},
      addEventListener: () => {},
      removeEventListener: () => {},
      dispatchEvent: () => false,
    }),
  });
}

afterEach(() => {
  window.localStorage.clear();
  delete document.documentElement.dataset.theme;
  delete document.documentElement.dataset.themePreset;
  document.documentElement.classList.remove("dark");
  document.documentElement.removeAttribute("style");
  stubPrefersDark(false);
});

describe("totp helpers", () => {
  it("formats 6-digit, 8-digit, whitespace-containing, and irregular codes", () => {
    expect(formatTotpCode("482910")).toBe("482 910");
    expect(formatTotpCode("482 910")).toBe("482 910");
    expect(formatTotpCode("48291024")).toBe("4829 1024");
    expect(formatTotpCode("123")).toBe("123");
    expect(formatTotpCode("1234567")).toBe("123 456 7");
  });

  it("computes remaining seconds accurately across window boundaries and hostile edge inputs", () => {
    expect(computeRemainingSeconds(30, 0)).toBe(30);
    expect(computeRemainingSeconds(30, 12_000)).toBe(18);
    expect(computeRemainingSeconds(30, 29_999)).toBe(1);
    expect(computeRemainingSeconds(30, 30_000)).toBe(30);
    expect(computeRemainingSeconds(60, 10_000)).toBe(50);
    // Non-positive, sub-1, or NaN periods safely fall back to 30s.
    expect(computeRemainingSeconds(0, 5_000)).toBe(25);
    expect(computeRemainingSeconds(0.5, 5_000)).toBe(25);
    expect(computeRemainingSeconds(Number.NaN, 5_000)).toBe(25);
    // Negative timestamps use Euclidean modulo, strictly within [1, period].
    expect(computeRemainingSeconds(30, -1_000)).toBe(1);
    expect(computeRemainingSeconds(30, -30_000)).toBe(30);
    // Non-finite nowMs falls back to Date.now() and returns finite integer in [1, 30].
    const fallbackNow = computeRemainingSeconds(30, Number.NaN);
    expect(Number.isInteger(fallbackNow)).toBe(true);
    expect(fallbackNow).toBeGreaterThanOrEqual(1);
    expect(fallbackNow).toBeLessThanOrEqual(30);
  });

  it("computes clamped ring progress and expiring-soon threshold", () => {
    expect(computeRingProgress(30, 30)).toBe(1);
    expect(computeRingProgress(15, 30)).toBe(0.5);
    expect(computeRingProgress(0, 30)).toBe(0);
    expect(computeRingProgress(-5, 30)).toBe(0);
    expect(computeRingProgress(45, 30)).toBe(1);

    expect(isTotpExpiringSoon(5)).toBe(true);
    expect(isTotpExpiringSoon(1)).toBe(true);
    expect(isTotpExpiringSoon(0)).toBe(true);
    expect(isTotpExpiringSoon(6)).toBe(false);
    expect(isTotpExpiringSoon(18)).toBe(false);
  });
});

describe("theme helpers & theme tokens", () => {
  it("applies light and dark themes to documentElement and persists to localStorage", () => {
    expect(applyThemeToDocument("light")).toBe("light");
    expect(document.documentElement.dataset.theme).toBe("light");
    expect(document.documentElement.classList.contains("dark")).toBe(false);
    expect(document.documentElement.style.colorScheme).toBe("light");
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe("light");
    expect(getStoredTheme()).toBe("light");

    expect(applyThemeToDocument("dark")).toBe("dark");
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(document.documentElement.classList.contains("dark")).toBe(true);
    expect(document.documentElement.style.colorScheme).toBe("dark");
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe("dark");
    expect(getStoredTheme()).toBe("dark");
  });

  it("resolves system theme from prefers-color-scheme and cycles preferences cleanly", () => {
    stubPrefersDark(false);
    expect(resolveEffectiveTheme("system")).toBe("light");
    expect(applyThemeToDocument("system")).toBe("light");
    expect(document.documentElement.dataset.theme).toBe("light");

    stubPrefersDark(true);
    expect(resolveEffectiveTheme("system")).toBe("dark");
    expect(applyThemeToDocument("system")).toBe("dark");
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(document.documentElement.classList.contains("dark")).toBe(true);
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe("system");

    expect(nextThemePreference("light")).toBe("dark");
    expect(nextThemePreference("dark")).toBe("system");
    expect(nextThemePreference("system")).toBe("light");
  });

  it("defines exact warm light and dark palettes, Geist fonts, and oklab tint tokens without oklch", () => {
    const tokensCss = fs.readFileSync(
      path.resolve(import.meta.dirname, "../styles/tokens.css"),
      "utf8"
    );
    const indexCss = fs.readFileSync(
      path.resolve(import.meta.dirname, "../index.css"),
      "utf8"
    );
    // Warm porcelain
    expect(tokensCss).toContain("--bg-canvas: #FBF7F3;");
    expect(tokensCss).toContain("--bg-surface: #FFFCF8;");
    expect(tokensCss).toContain("--text-primary: #251B15;");
    expect(tokensCss).toContain("--cta-primary-bg: #301F16;");
    expect(tokensCss).toContain("--cta-primary-text: #FFFFFF;");
    expect(tokensCss).toContain("--accent: #301F16;");
    // Warm charcoal
    expect(tokensCss).toContain("--bg-canvas: #1E1B1C;");
    expect(tokensCss).toContain("--bg-surface: #292526;");
    expect(tokensCss).toContain("--text-primary: #FBF1E8;");
    expect(tokensCss).toContain("--cta-primary-bg: #F7EDE2;");
    expect(tokensCss).toContain("--cta-primary-text: #211915;");
    // Offline Geist Variable typography & oklab neutral mixing (never oklch)
    expect(tokensCss).toContain('"Geist Variable"');
    expect(tokensCss).toContain('"Geist Mono Variable"');
    expect(tokensCss).toContain("color-mix(in oklab,");
    expect(tokensCss).not.toContain("in oklch");
    expect(indexCss).not.toContain("in oklch");
  });

  it("forbids 'in oklch' and hardcoded Tailwind palette color classes across all non-test src files", () => {
    const srcRoot = path.resolve(import.meta.dirname, "..");
    const oklchRe = /\bin\s+oklch\b/i;
    const twPaletteRe =
      /(?:^|[^A-Za-z0-9-])(bg|text|border(?:-[trblxyse])?|ring(?:-offset)?|outline|fill|stroke|from|via|to|divide|accent|caret|decoration|shadow|placeholder)-(slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose)-[0-9]{2,3}(?=[^A-Za-z0-9-]|$)/g;

    // Self-check patterns dynamically so Tailwind v4's source scanner never emits
    // synthetic palette utilities into production CSS bundles.
    expect(oklchRe.test(["color-mix(in", "OKLCH, white 10%, black)"].join("  "))).toBe(true);
    expect(oklchRe.test("color-mix(in oklab, white 10%, black)")).toBe(false);
    const sampleBadClasses = [
      ["hover:bg", "zinc", "900/80"].join("-"),
      ["border", "t", "slate", "300"].join("-"),
      ["outline", "red", "500"].join("-"),
    ].join(" ");
    expect(sampleBadClasses.match(twPaletteRe)).toHaveLength(3);
    expect("bg-bg-surface text-text-primary border-border-hairline".match(twPaletteRe)).toBeNull();

    const files: string[] = [];
    const walk = (dir: string) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          walk(full);
        } else if (
          /\.(ts|tsx|css)$/.test(entry.name) &&
          !/\.test\./.test(entry.name)
        ) {
          files.push(full);
        }
      }
    };
    walk(srcRoot);
    expect(files.length).toBeGreaterThan(20);

    const oklchHits: string[] = [];
    const paletteHits: string[] = [];
    for (const file of files) {
      const rel = path.relative(srcRoot, file).replaceAll("\\", "/");
      const lines = fs.readFileSync(file, "utf8").split("\n");
      lines.forEach((line, idx) => {
        if (oklchRe.test(line)) {
          oklchHits.push(`${rel}:${idx + 1}: ${line.trim()}`);
        }
        twPaletteRe.lastIndex = 0;
        let match: RegExpExecArray | null;
        while ((match = twPaletteRe.exec(line)) !== null) {
          paletteHits.push(`${rel}:${idx + 1}: ${match[0].trim()}`);
        }
      });
    }

    expect(oklchHits, "Found forbidden 'in oklch' interpolation").toEqual([]);
    expect(
      paletteHits,
      "Found hardcoded Tailwind palette color classes (use semantic theme CSS vars)"
    ).toEqual([]);

    // Ensure index.html places the unconditional fallback favicon BEFORE media-scoped links
    // so Chromium/Edge does not override dark-mode prefers-color-scheme selection.
    const indexHtml = fs.readFileSync(
      path.resolve(srcRoot, "../index.html"),
      "utf8"
    );
    const fallbackIdx = indexHtml.indexOf(
      '<link rel="icon" type="image/svg+xml" href="/src/assets/onigiri-mark-layered-light.svg" />'
    );
    const darkMediaIdx = indexHtml.indexOf('media="(prefers-color-scheme: dark)"');
    expect(fallbackIdx).toBeGreaterThan(-1);
    expect(darkMediaIdx).toBeGreaterThan(fallbackIdx);

    // Every .cfm-data-table must opt into table-fixed so unbroken hostnames/URLs cannot blow out columns.
    const unfixedTables: string[] = [];
    for (const file of files) {
      if (!file.endsWith(".tsx")) continue;
      const src = fs.readFileSync(file, "utf8");
      for (const m of src.matchAll(/<table\b[^>]*className="([^"]*cfm-data-table[^"]*)"/g)) {
        if (!m[1].includes("table-fixed")) {
          unfixedTables.push(path.relative(srcRoot, file));
        }
      }
    }
    expect(unfixedTables, "Found .cfm-data-table without table-fixed").toEqual([]);

    // ContextMenuSubTrigger must constrain nested Lucide SVG icons identically to ContextMenuItem.
    const ctxMenuSrc = fs.readFileSync(
      path.resolve(srcRoot, "components/ui/ContextMenu.tsx"),
      "utf8"
    );
    const subTriggerBlock = ctxMenuSrc.slice(
      ctxMenuSrc.indexOf("ContextMenuSubTrigger ="),
      ctxMenuSrc.indexOf("ContextMenuSubContent =")
    );
    expect(subTriggerBlock).toContain("[&_svg]:h-3.5");
    expect(subTriggerBlock).toContain("[&_svg]:w-3.5");
    // ContextMenu must use the live .cfm-popover animation class (never dead cfm-pop).
    expect(ctxMenuSrc).toContain("cfm-popover");
    expect(ctxMenuSrc).not.toMatch(/\bcfm-pop(?![-\w])/);

    // :focus-visible uses outline (never shadow-only box-shadow suppressed by sculpted primitives),
    // cards/rows expose unlayered :focus-visible, .cfm-row-reveal keeps open dropdown triggers visible,
    // and dark mode softens platform avatar brand mix for >= 3:1 icon contrast.
    const indexCssSrc = fs.readFileSync(
      path.resolve(srcRoot, "index.css"),
      "utf8"
    );
    expect(indexCssSrc).toContain("outline: 2px solid var(--focus-outline);");
    expect(indexCssSrc).toContain(".cfm-studio-card:focus-visible");
    expect(indexCssSrc).toContain('.cfm-row-reveal:has([aria-expanded="true"])');
    expect(indexCssSrc).toContain("--avatar-platform-mix: 82%;");
    expect(indexCssSrc).toContain("--avatar-platform-mix: 60%;");
  });

  it("ships 11 readable offline theme presets with WCAG 4.5:1 derivation and clean override reset", () => {
    expect(THEME_PRESETS).toHaveLength(11);
    for (const preset of THEME_PRESETS) {
      expect(
        contrastRatioHex(preset.palette.textPrimary, preset.palette.bgCanvas),
        `${preset.id} primary text contrast`
      ).toBeGreaterThanOrEqual(4.5);
    }
    // Danger buttons use --text-inverse (#111318 in dark themes) for WCAG AA >= 4.5:1 across all 8 dark themes.
    const darkDangerPalettes = [
      { id: "default-dark", danger: DEFAULT_DARK_PALETTE.statusDanger },
      ...THEME_PRESETS.filter((p) => p.mode === "dark").map((p) => ({
        id: p.id,
        danger: p.palette.statusDanger,
      })),
    ];
    for (const entry of darkDangerPalettes) {
      expect(
        contrastRatioHex("#111318", entry.danger),
        `${entry.id} danger button inverse text contrast`
      ).toBeGreaterThanOrEqual(4.5);
    }

    const liftedLight = ensureReadableColor("#9CA3AF", "#FFFFFF");
    expect(contrastRatioHex(liftedLight, "#FFFFFF")).toBeGreaterThanOrEqual(4.5);
    const liftedDark = ensureReadableColor("#4B5563", "#121316");
    expect(contrastRatioHex(liftedDark, "#121316")).toBeGreaterThanOrEqual(4.5);

    expect(applyThemeToDocument("light", "tokyo-night")).toBe("dark");
    expect(document.documentElement.dataset.theme).toBe("dark");
    expect(document.documentElement.dataset.themePreset).toBe("tokyo-night");
    expect(document.documentElement.style.getPropertyValue("--bg-canvas")).toBe(
      "#1A1B26"
    );
    expect(window.localStorage.getItem(THEME_PRESET_STORAGE_KEY)).toBe(
      "tokyo-night"
    );
    expect(getStoredThemePreset()).toBe("tokyo-night");

    expect(applyThemeToDocument("light", "default")).toBe("light");
    expect(document.documentElement.dataset.themePreset).toBe("default");
    expect(document.documentElement.style.getPropertyValue("--bg-canvas")).toBe(
      ""
    );
    expect(getStoredThemePreset()).toBe("default");
  });

  it("normalizes, steps, clamps, and persists continuous UI DPI scale cleanly", async () => {
    window.localStorage.removeItem(UI_SCALE_STORAGE_KEY);
    expect(getStoredUiScale()).toBe(DEFAULT_UI_SCALE);
    expect(formatUiScalePercent(DEFAULT_UI_SCALE)).toBe("110%");
    expect(normalizeUiScale("invalid")).toBe(DEFAULT_UI_SCALE);
    expect(normalizeUiScale(1.24)).toBe(1.24);
    expect(normalizeUiScale(1.376)).toBe(1.38);
    expect(normalizeUiScale(0.2)).toBe(0.75);
    expect(normalizeUiScale(3.5)).toBe(2);

    expect(stepUiScale(0.75, "out")).toBe(0.75);
    expect(stepUiScale(0.78, "out")).toBe(0.75);
    expect(stepUiScale(0.9, "in")).toBe(0.95);
    expect(stepUiScale(1.1, "in")).toBe(1.15);
    expect(stepUiScale(1.98, "in")).toBe(2);
    expect(stepUiScale(2, "in")).toBe(2);

    const applied = await applyUiScale(1.37);
    expect(applied).toBe(1.37);
    expect(window.localStorage.getItem(UI_SCALE_STORAGE_KEY)).toBe("1.37");
    expect(document.documentElement.dataset.uiScale).toBe("1.37");
  });
});

describe("errors & api IPC wrapper", () => {
  it("unwrapIpc returns data on ok result and throws CfmAppError on structured error result", async () => {
    const data = await unwrapIpc(
      Promise.resolve({ status: "ok", data: { id: "profile-1" } })
    );
    expect(data).toEqual({ id: "profile-1" });

    await expect(
      unwrapIpc(
        Promise.resolve({
          status: "error",
          error: {
            code: "KERNEL_IN_USE",
            params: { version: "v159.0-beta.43", count: "2" },
          },
        })
      )
    ).rejects.toSatisfy((err: unknown) => {
      expect(err).toBeInstanceOf(CfmAppError);
      const appErr = err as CfmAppError;
      expect(appErr.code).toBe("KERNEL_IN_USE");
      expect(appErr.params).toEqual({
        version: "v159.0-beta.43",
        count: "2",
      });
      return true;
    });
  });

  it("unwrapIpc normalizes rejected plain-object AppError payloads and JS Errors", async () => {
    await expect(
      unwrapIpc(
        Promise.reject({
          code: "VAULT_LOCKED",
          params: {},
        })
      )
    ).rejects.toMatchObject({
      name: "CfmAppError",
      code: "VAULT_LOCKED",
      params: {},
    });

    await expect(
      unwrapIpc(Promise.reject(new TypeError("IPC transport unavailable")))
    ).rejects.toMatchObject({
      name: "CfmAppError",
      code: "INTERNAL_ERROR",
      params: { detail: "IPC transport unavailable" },
    });
  });

  it("classifies vault, preflight (force-ignorable vs hard), kernel, and archive errors accurately", () => {
    expect(isVaultLockedError(new CfmAppError("VAULT_LOCKED"))).toBe(true);
    expect(isVaultLockedError(new CfmAppError("INVALID_MASTER_PASSWORD"))).toBe(
      false
    );

    const forceIgnorableCodes = [
      "PROXY_REQUIRED_IN_STRICT_MODE",
      "PROXY_UNREACHABLE",
      "GEO_IP_LOOKUP_FAILED",
      "TIMEZONE_MISMATCH",
      "LOCALE_REGION_MISMATCH",
    ] as const;

    for (const code of forceIgnorableCodes) {
      const err = new CfmAppError(code);
      expect(isPreflightError(err), `${code} should be preflight`).toBe(true);
      expect(canForceIgnoreError(err), `${code} should be force-ignorable`).toBe(
        true
      );
    }

    const hardPreflightCodes = [
      "PROXY_AUTH_FAILED",
      "INVALID_FINGERPRINT_OVERRIDE",
    ] as const;

    for (const code of hardPreflightCodes) {
      const err = new CfmAppError(code);
      expect(isPreflightError(err), `${code} should be preflight`).toBe(true);
      expect(
        canForceIgnoreError(err),
        `${code} must NOT be force-ignorable`
      ).toBe(false);
    }

    expect(isPreflightError(new CfmAppError("PROFILE_NOT_FOUND"))).toBe(false);
    expect(canForceIgnoreError(new CfmAppError("PROFILE_NOT_FOUND"))).toBe(
      false
    );

    expect(isKernelMissingError(new CfmAppError("KERNEL_NOT_INSTALLED"))).toBe(
      true
    );
    expect(isKernelMissingError(new CfmAppError("KERNEL_BINARY_MISSING"))).toBe(
      true
    );
    expect(isArchivePasswordError(new CfmAppError("ARCHIVE_PASSWORD_REQUIRED"))).toBe(
      true
    );
    expect(isArchivePasswordError(new CfmAppError("ARCHIVE_DECRYPTION_FAILED"))).toBe(
      true
    );
  });

  it("falls back to shutdownAllRunningProfiles when confirmAppExit hits unknown_command on cfm-cli bridge", async () => {
    const confirmSpy = vi
      .spyOn(commands, "confirmAppExit")
      .mockResolvedValue({
        status: "error",
        error: {
          code: "VALIDATION_FAILED",
          params: { field: "cmd", reason: "unknown_command" },
        },
      });
    const shutdownSpy = vi
      .spyOn(commands, "shutdownAllRunningProfiles")
      .mockResolvedValue({ status: "ok", data: 2 });

    await expect(api.confirmAppExit(true)).resolves.toBeUndefined();
    expect(confirmSpy).toHaveBeenCalledWith(true);
    expect(shutdownSpy).toHaveBeenCalledTimes(1);

    shutdownSpy.mockClear();
    await expect(api.confirmAppExit(false)).resolves.toBeUndefined();
    expect(confirmSpy).toHaveBeenCalledWith(false);
    expect(shutdownSpy).not.toHaveBeenCalled();

    confirmSpy.mockResolvedValueOnce({
      status: "error",
      error: {
        code: "INTERNAL_ERROR",
        params: { detail: "window destroy failed" },
      },
    });
    await expect(api.confirmAppExit(true)).rejects.toMatchObject({
      code: "INTERNAL_ERROR",
      params: { detail: "window destroy failed" },
    });
  });

  it("never leaks [object Object] or crashes on null-prototype/throwing/circular rejections", () => {
    const withMsg = normalizeToCfmAppError({ message: "IPC bridge closed" });
    expect(withMsg.code).toBe("INTERNAL_ERROR");
    expect(withMsg.params.detail).toBe("IPC bridge closed");

    const unknownCodeObj = normalizeToCfmAppError({ code: "UNKNOWN_CODE" });
    expect(unknownCodeObj.code).toBe("INTERNAL_ERROR");
    expect(unknownCodeObj.params.detail).not.toContain("[object Object]");
    expect(unknownCodeObj.params.detail).toContain("UNKNOWN_CODE");

    const emptyObj = normalizeToCfmAppError({});
    expect(emptyObj.params.detail).toBe("unknown");

    const circular: Record<string, unknown> = {};
    circular.self = circular;
    const circularErr = normalizeToCfmAppError(circular);
    expect(circularErr.params.detail).toBe("unknown");
    expect(circularErr.params.detail).not.toContain("[object Object]");

    const nullProto = Object.create(null) as Record<string, unknown>;
    expect(normalizeToCfmAppError(nullProto).params.detail).toBe("unknown");

    const throwingObj = {
      toString() {
        throw new Error("toString exploded");
      },
      toJSON() {
        throw new Error("toJSON exploded");
      },
    };
    expect(normalizeToCfmAppError(throwingObj).params.detail).toBe("unknown");

    // Nested objects inside params must also serialize cleanly without [object Object]
    const nestedParamErr = normalizeToCfmAppError({
      code: "INTERNAL_ERROR",
      params: { detail: { nested: 1 } },
    });
    expect(nestedParamErr.params.detail).toBe('{"nested":1}');
    expect(nestedParamErr.params.detail).not.toContain("[object Object]");
  });

  it("keeps error classification predicates 100% consistent on JSON-stringified Error instances", () => {
    const vaultErr = new Error(
      JSON.stringify({ code: "VAULT_LOCKED", params: {} })
    );
    expect(normalizeToCfmAppError(vaultErr).code).toBe("VAULT_LOCKED");
    expect(isVaultLockedError(vaultErr)).toBe(true);

    const preflightWarnErr = new Error(
      JSON.stringify({
        code: "TIMEZONE_MISMATCH",
        params: { profile_tz: "Europe/Berlin", proxy_tz: "America/New_York" },
      })
    );
    expect(isPreflightError(preflightWarnErr)).toBe(true);
    expect(canForceIgnoreError(preflightWarnErr)).toBe(true);

    const hardPreflightErr = new Error(
      JSON.stringify({
        code: "PROXY_AUTH_FAILED",
        params: { host: "1.2.3.4", port: "8080" },
      })
    );
    expect(isPreflightError(hardPreflightErr)).toBe(true);
    expect(canForceIgnoreError(hardPreflightErr)).toBe(false);

    const kernelMissingErr = new Error(
      JSON.stringify({ code: "KERNEL_NOT_INSTALLED", params: {} })
    );
    expect(isKernelMissingError(kernelMissingErr)).toBe(true);

    const archivePwErr = new Error(
      JSON.stringify({ code: "ARCHIVE_PASSWORD_REQUIRED", params: {} })
    );
    expect(isArchivePasswordError(archivePwErr)).toBe(true);
  });

  it("prevents reserved i18next option keys in error params from hijacking formatAppError", async () => {
    await changeAppLanguage("en-US");
    const t = i18n.t.bind(i18n);

    const lngCollision = formatAppError(
      t,
      new CfmAppError("VAULT_LOCKED", { lng: "zh-CN", fallbackLng: "zh-CN" })
    );
    expect(lngCollision).toContain("Vault is locked");
    expect(lngCollision).not.toContain("保险库已锁定");

    const nsCollision = formatAppError(
      t,
      new CfmAppError("VAULT_LOCKED", { ns: "nonexistent" })
    );
    expect(nsCollision).toContain("Vault is locked");
    expect(nsCollision).not.toContain("Unexpected internal error");
  });

  it("preserves the action timeout until both hover and keyboard focus leave", () => {
    vi.useFakeTimers();
    const ui = useUiStore.getState();
    try {
      ui.clearToasts();
      const action = { message: "Moved", actionLabel: "Undo", onAction: vi.fn() };
      const id = ui.pushToast(action);
      vi.advanceTimersByTime(3500);
      ui.setToastPaused(id, "pointer", true);
      ui.setToastPaused(id, "focus", true);
      vi.advanceTimersByTime(6000);
      expect(ui.pushToast(action)).toBe(id);
      ui.setToastPaused(id, "pointer", false);
      vi.advanceTimersByTime(6000);
      expect(useUiStore.getState().toasts).toHaveLength(1);
      ui.setToastPaused(id, "focus", false);
      vi.advanceTimersByTime(5000);
      expect(useUiStore.getState().toasts).toHaveLength(0);
    } finally {
      ui.clearToasts();
      vi.useRealTimers();
    }
  });

  it("deduplicates active toasts with identical message and tone in uiStore", () => {
    useUiStore.getState().clearToasts();
    const id1 = useUiStore
      .getState()
      .pushToast({ message: "UA synced", tone: "success" });
    const id2 = useUiStore
      .getState()
      .pushToast({ message: "UA synced", tone: "success" });
    expect(id2).toBe(id1);
    expect(useUiStore.getState().toasts).toHaveLength(1);

    // Different tone or message still pushes normally
    const id3 = useUiStore
      .getState()
      .pushToast({ message: "UA synced", tone: "warning" });
    expect(id3).not.toBe(id1);
    expect(useUiStore.getState().toasts).toHaveLength(2);
    useUiStore.getState().clearToasts();
  });
});

describe("format helpers", () => {
  it("converts ISO-2 country codes to Unicode flags and ignores invalid inputs", () => {
    expect(countryCodeToFlag("US")).toBe("🇺🇸");
    expect(countryCodeToFlag("de")).toBe("🇩🇪");
    expect(countryCodeToFlag(" GB ")).toBe("🇬🇧");
    expect(countryCodeToFlag("")).toBe("");
    expect(countryCodeToFlag("USA")).toBe("");
    expect(countryCodeToFlag("12")).toBe("");
    expect(countryCodeToFlag(null)).toBe("");
    expect(countryCodeToFlag(undefined)).toBe("");
  });

  it("formats byte sizes and transfer speeds cleanly", () => {
    expect(formatBytes(0)).toBe("0 B");
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1024)).toBe("1.00 KB");
    expect(formatBytes(48.2 * 1024 * 1024)).toBe("48.2 MB");
    expect(formatBytes(1.4 * 1024 * 1024 * 1024)).toBe("1.40 GB");
    expect(formatBytes(null)).toBe("—");
    expect(formatBytes(-1)).toBe("—");
    expect(formatBytes(Number.NaN)).toBe("—");

    expect(formatSpeed(0)).toBe("0 B/s");
    expect(formatSpeed(null)).toBe("0 B/s");
    expect(formatSpeed(-100)).toBe("0 B/s");
    expect(formatSpeed(512)).toBe("512 B/s");
    expect(formatSpeed(12.4 * 1024 * 1024)).toBe("12.4 MB/s");
  });

  it("formats calendar dates as YYYY-MM-DD and returns em dash for invalid input", () => {
    const localMidday = new Date(2026, 9, 5, 12, 0, 0);
    const localEpochSec = Math.floor(localMidday.getTime() / 1000);
    expect(formatIsoDate(localMidday.getTime())).toBe("2026-10-05");
    expect(formatIsoDate(localEpochSec)).toBe("2026-10-05");
    expect(formatIsoDate("2026-01-09T12:00:00")).toBe("2026-01-09");
    expect(formatIsoDate(null)).toBe("—");
    expect(formatIsoDate(undefined)).toBe("—");
    expect(formatIsoDate("")).toBe("—");
    expect(formatIsoDate("   ")).toBe("—");
    expect(formatIsoDate("not-a-date")).toBe("—");
    expect(formatIsoDate(0)).toBe("—");
    expect(formatIsoDate(-100)).toBe("—");
    expect(formatIsoDate(Number.NaN)).toBe("—");
  });

  it("formats compact timestamps as YYYY-MM-DD HH:mm and falls back to em dash", () => {
    const localSample = new Date(2026, 11, 8, 9, 4, 0);
    expect(formatCompactDateTime(localSample.getTime())).toBe("2026-12-08 09:04");
    expect(formatCompactDateTime("2026-01-09T21:44:12")).toBe("2026-01-09 21:44");
    expect(formatCompactDateTime(null)).toBe("—");
    expect(formatCompactDateTime("invalid")).toBe("—");
  });
});

function makeRemoteRelease(
  overrides: Partial<RemoteKernelRelease>
): RemoteKernelRelease {
  return {
    tag_name: "v0.5.1",
    version: "apostate-155.0.8059.31-v0.5.1",
    firefox_major: 155,
    chromium_version: "155.0.8059.31",
    engine_kind: "chromium",
    dialect: "apostate",
    source_repo: "heretic-tech/apostate",
    archive_format: "zip",
    asset_name: "apostate.zip",
    download_url: "https://example.invalid/apostate.zip",
    size_bytes: 180_000_000,
    sha256: "a".repeat(64),
    interface_version: 1,
    manifest: null,
    published_at: "2026-10-05T10:00:00Z",
    prerelease: false,
    ...overrides,
  };
}

describe("kernel release grouping & missing-kernel resolver", () => {
  it("groups Chromium releases by chromium_version and keeps Camoufox flat", () => {
    expect(groupRemoteKernelReleases([], "chromium")).toEqual([]);
    expect(groupRemoteKernelReleases([], "camoufox")).toEqual([]);

    const r155New = makeRemoteRelease({
      tag_name: "v0.5.1",
      version: "apostate-155.0.8059.31-v0.5.1",
      chromium_version: "155.0.8059.31",
    });
    const r155Old = makeRemoteRelease({
      tag_name: "v0.5.0",
      version: "apostate-155.0.8059.31-v0.5.0",
      chromium_version: "155.0.8059.31",
    });
    const r154 = makeRemoteRelease({
      tag_name: "v0.4.2",
      version: "apostate-154.0.8000.10-v0.4.2",
      chromium_version: "154.0.8000.10",
    });
    const rNoCr = makeRemoteRelease({
      tag_name: "v0.3.0",
      version: "apostate-custom",
      chromium_version: null,
    });
    const r155Oldest = makeRemoteRelease({
      tag_name: "v0.4.9",
      version: "apostate-155.0.8059.31-v0.4.9",
      chromium_version: "155.0.8059.31",
    });

    const grouped = groupRemoteKernelReleases(
      [r155New, r155Old, r154, rNoCr, r155Oldest],
      "chromium"
    );
    expect(grouped).toHaveLength(3);
    expect(grouped[0]).toEqual({
      groupKey: "155.0.8059.31",
      primary: r155New,
      olderPatches: [r155Old, r155Oldest],
      isLatest: true,
    });
    expect(grouped[1]).toEqual({
      groupKey: "154.0.8000.10",
      primary: r154,
      olderPatches: [],
      isLatest: false,
    });
    expect(grouped[2]).toEqual({
      groupKey: "apostate-custom::v0.3.0",
      primary: rNoCr,
      olderPatches: [],
      isLatest: false,
    });

    const fxA = makeRemoteRelease({
      tag_name: "v159.0-beta.43",
      version: "v159.0-beta.43",
      engine_kind: "camoufox",
      chromium_version: "159.0.0.0",
    });
    const fxB = makeRemoteRelease({
      tag_name: "v159.0-beta.42",
      version: "v159.0-beta.42",
      engine_kind: "camoufox",
      chromium_version: "159.0.0.0",
    });
    const fxGrouped = groupRemoteKernelReleases([fxA, fxB], "camoufox");
    expect(fxGrouped).toHaveLength(2);
    expect(fxGrouped[0]).toEqual({
      groupKey: "v159.0-beta.43",
      primary: fxA,
      olderPatches: [],
      isLatest: true,
    });
    expect(fxGrouped[1]).toEqual({
      groupKey: "v159.0-beta.42",
      primary: fxB,
      olderPatches: [],
      isLatest: false,
    });
  });

  it("extracts missing-kernel context with params.engine overriding fallback", () => {
    expect(
      resolveMissingKernelContext(new CfmAppError("KERNEL_NOT_INSTALLED"))
    ).toEqual({
      engine: "camoufox",
      errorCode: "KERNEL_NOT_INSTALLED",
      missingVersion: null,
    });

    expect(
      resolveMissingKernelContext(
        new CfmAppError("KERNEL_NOT_INSTALLED"),
        "chromium"
      )
    ).toEqual({
      engine: "chromium",
      errorCode: "KERNEL_NOT_INSTALLED",
      missingVersion: null,
    });

    expect(
      resolveMissingKernelContext(
        new CfmAppError("KERNEL_NOT_FOUND", {
          engine: "chromium",
          version: "  apostate-155.0.8059.31-v0.5.1  ",
        }),
        "camoufox"
      )
    ).toEqual({
      engine: "chromium",
      errorCode: "KERNEL_NOT_FOUND",
      missingVersion: "apostate-155.0.8059.31-v0.5.1",
    });

    expect(
      resolveMissingKernelContext(
        new CfmAppError("KERNEL_BINARY_MISSING", {
          engine: "camoufox",
          version: "   ",
        }),
        "chromium"
      )
    ).toEqual({
      engine: "camoufox",
      errorCode: "KERNEL_BINARY_MISSING",
      missingVersion: null,
    });

    expect(
      resolveMissingKernelContext(new CfmAppError("PROFILE_NOT_FOUND"))
    ).toBeNull();
    expect(
      resolveMissingKernelContext(new CfmAppError("VAULT_LOCKED"))
    ).toBeNull();
    expect(resolveMissingKernelContext(new Error("boom"))).toBeNull();
  });
});

describe("shortcut registry & motion direction helpers", () => {
  it("generates collision-free sequential profile names case-insensitively", () => {
    expect(nextProfileName([])).toBe("Profile 1");
    expect(nextProfileName(["Profile 1", "profile 2", "Other"])).toBe("Profile 3");
    expect(nextProfileName(["Profile 1", "Profile 3"])).toBe("Profile 2");
    expect(nextProfileName(["配置 1"], "配置")).toBe("配置 2");
  });

  it("matches keyboard shortcuts and formats platform keycaps from a single source", () => {
    const paletteDef = SHORTCUTS.find((s) => s.id === "openPalette")!;
    const shortcutsDef = SHORTCUTS.find((s) => s.id === "openShortcuts")!;
    const stopAllDef = SHORTCUTS.find((s) => s.id === "stopAllRunning")!;

    expect(
      matchesShortcut(
        new KeyboardEvent("keydown", { key: "k", ctrlKey: true }),
        paletteDef
      )
    ).toBe(true);
    expect(
      matchesShortcut(new KeyboardEvent("keydown", { key: "k" }), paletteDef)
    ).toBe(false);
    expect(
      matchesShortcut(
        new KeyboardEvent("keydown", { key: "?", ctrlKey: true, shiftKey: true }),
        shortcutsDef
      )
    ).toBe(true);
    expect(
      matchesShortcut(
        new KeyboardEvent("keydown", { key: "s", ctrlKey: true, shiftKey: true }),
        stopAllDef
      )
    ).toBe(true);
    expect(
      matchesShortcut(
        new KeyboardEvent("keydown", { key: "s", ctrlKey: true }),
        stopAllDef
      )
    ).toBe(false);

    expect(formatShortcutKeys("openPalette", false)).toEqual(["Ctrl", "K"]);
    expect(formatShortcutKeys("openPalette", true)).toEqual(["⌘", "K"]);
    expect(formatShortcutLabel("stopAllRunning", false)).toBe("Ctrl+Shift+S");
    expect(formatShortcutLabel("stopAllRunning", true)).toBe("⌘⇧S");
  });

  it("computes directional tab slide polarity cleanly", () => {
    expect(tabDirection(NAV_ORDER, "profiles", "proxies")).toBe(1);
    expect(tabDirection(NAV_ORDER, "trash", "profiles")).toBe(-1);
    expect(tabDirection(NAV_ORDER, "profiles", "profiles")).toBe(1);
    expect(tabDirection(NAV_ORDER, undefined, "proxies")).toBe(1);
  });
});

describe("offline profile avatar catalog & helpers", () => {
  it("provides unique curated Simple Icons platforms, Lucide generic icons, and Fluent Emoji 3D assets with MIT license", () => {
    expect(PLATFORM_ICONS.length).toBe(44);
    expect(new Set(PLATFORM_ICONS.map((p) => p.slug)).size).toBe(PLATFORM_ICONS.length);
    for (const pf of PLATFORM_ICONS) {
      expect(pf.path.length).toBeGreaterThan(10);
      expect(pf.hex).toMatch(/^#[0-9A-Fa-f]{6}$/);
    }
    expect(PLATFORM_ICONS.find((p) => p.slug === "steam")?.monochrome).toBe(true);

    expect(GENERIC_ICONS.length).toBe(24);
    expect(new Set(GENERIC_ICONS.map((g) => g.slug)).size).toBe(GENERIC_ICONS.length);

    expect(FLUENT_EMOJIS.length).toBe(30);
    expect(new Set(FLUENT_EMOJIS.map((e) => e.slug)).size).toBe(FLUENT_EMOJIS.length);
    expect(resolveFluentEmojiUrl("🍙")).toBeTruthy();
    // Variation-selector tolerance: shopping bags matches with or without U+FE0F
    expect(resolveFluentEmojiUrl("🛍️")).toBeTruthy();
    expect(resolveFluentEmojiUrl("🛍")).toBe(resolveFluentEmojiUrl("🛍️"));
    expect(resolveFluentEmojiUrl("🐉")).toBeNull();

    const licensePath = path.resolve(
      import.meta.dirname,
      "../assets/fluent-emoji/LICENSE.txt"
    );
    expect(fs.existsSync(licensePath)).toBe(true);
    expect(fs.readFileSync(licensePath, "utf8")).toContain("MIT License");
  });

  it("parses avatar tokens, extracts safe first grapheme emoji, and persists default avatar preferences", () => {
    expect(parseAvatarIconToken(null)).toBeNull();
    expect(parseAvatarIconToken("   ")).toBeNull();
    expect(parseAvatarIconToken("invalid:foo")).toBeNull();
    expect(parseAvatarIconToken("platform:github")).toEqual({
      kind: "platform",
      slug: "github",
    });
    expect(parseAvatarIconToken("icon:megaphone")).toEqual({
      kind: "icon",
      slug: "megaphone",
    });
    expect(parseAvatarIconToken("emoji:🦊")).toEqual({
      kind: "emoji",
      glyph: "🦊",
    });

    expect(extractFirstEmojiToken("  🐉🔥  ")).toBe("emoji:🐉");
    expect(extractFirstEmojiToken("<script>")).toBeNull();
    expect(extractFirstEmojiToken("   ")).toBeNull();

    expect(DEFAULT_AVATAR_STYLE).toBe("onigiri");
    expect(DEFAULT_AVATAR_SHAPE).toBe("squircle");

    useUiStore.getState().setProfileAvatarStyle("orb");
    useUiStore.getState().setProfileAvatarShape("circle");
    expect(window.localStorage.getItem(AVATAR_STYLE_STORAGE_KEY)).toBe("orb");
    expect(window.localStorage.getItem(AVATAR_SHAPE_STORAGE_KEY)).toBe("circle");

    useUiStore.getState().setProfileAvatarStyle(DEFAULT_AVATAR_STYLE);
    useUiStore.getState().setProfileAvatarShape(DEFAULT_AVATAR_SHAPE);
  });
});

import { afterEach, describe, expect, it } from "vitest";
import i18n, { changeAppLanguage, resolveLanguage } from "@/i18n";
import enUS from "@/i18n/locales/en-US.json";
import zhCN from "@/i18n/locales/zh-CN.json";
import {
  ALL_ERROR_CODES,
  CfmAppError,
  formatAppError,
} from "@/lib/errors";

function flattenLocale(
  obj: Record<string, unknown>,
  prefix = ""
): Map<string, string> {
  const result = new Map<string, string>();
  for (const [key, value] of Object.entries(obj)) {
    const fullKey = prefix ? `${prefix}.${key}` : key;
    if (value !== null && typeof value === "object" && !Array.isArray(value)) {
      const nested = flattenLocale(value as Record<string, unknown>, fullKey);
      for (const [nk, nv] of nested) {
        result.set(nk, nv);
      }
    } else {
      if (typeof value !== "string") {
        throw new Error(`Locale key "${fullKey}" is not a string`);
      }
      result.set(fullKey, value);
    }
  }
  return result;
}

function extractPlaceholders(template: string): string[] {
  return Array.from(
    template.matchAll(/\{\{\s*([^}\s]+)\s*\}\}/g),
    (match) => match[1]
  ).sort();
}

const originalLanguageDescriptor = Object.getOwnPropertyDescriptor(
  Navigator.prototype,
  "language"
);
const originalLanguagesDescriptor = Object.getOwnPropertyDescriptor(
  Navigator.prototype,
  "languages"
);

function mockNavigatorLanguages(language: string, languages: string[]) {
  Object.defineProperty(window.navigator, "language", {
    configurable: true,
    get: () => language,
  });
  Object.defineProperty(window.navigator, "languages", {
    configurable: true,
    get: () => languages,
  });
}

afterEach(async () => {
  if (originalLanguageDescriptor) {
    Object.defineProperty(
      window.navigator,
      "language",
      originalLanguageDescriptor
    );
  }
  if (originalLanguagesDescriptor) {
    Object.defineProperty(
      window.navigator,
      "languages",
      originalLanguagesDescriptor
    );
  }
  await changeAppLanguage("en-US");
});

describe("i18n locale parity & error coverage", () => {
  const enFlat = flattenLocale(enUS as Record<string, unknown>);
  const zhFlat = flattenLocale(zhCN as Record<string, unknown>);

  it("maintains 100% key parity and zero empty leaf strings between en-US and zh-CN", () => {
    const enKeys = Array.from(enFlat.keys()).sort();
    const zhKeys = Array.from(zhFlat.keys()).sort();

    expect(enKeys.length).toBeGreaterThan(0);
    expect(zhKeys).toEqual(enKeys);

    for (const [key, value] of enFlat) {
      expect(
        value.trim().length,
        `en-US key "${key}" must not be empty`
      ).toBeGreaterThan(0);
    }
    for (const [key, value] of zhFlat) {
      expect(
        value.trim().length,
        `zh-CN key "${key}" must not be empty`
      ).toBeGreaterThan(0);
    }
  });

  it("maintains 100% {{param}} placeholder parity across every key in en-US and zh-CN", () => {
    const mismatches: Array<{ key: string; en: string[]; zh: string[] }> = [];

    for (const [key, enVal] of enFlat) {
      const zhVal = zhFlat.get(key) ?? "";
      const enParams = extractPlaceholders(enVal);
      const zhParams = extractPlaceholders(zhVal);
      if (JSON.stringify(enParams) !== JSON.stringify(zhParams)) {
        mismatches.push({ key, en: enParams, zh: zhParams });
      }
    }

    expect(mismatches).toEqual([]);
  });

  it("covers all 55 ErrorCode variants verbatim in both en-US.json and zh-CN.json", () => {
    expect(ALL_ERROR_CODES).toHaveLength(55);
    expect(new Set(ALL_ERROR_CODES).size).toBe(55);

    const expectedErrorKeys = [...ALL_ERROR_CODES].sort();
    const enErrorKeys = Object.keys(enUS.errors).sort();
    const zhErrorKeys = Object.keys(zhCN.errors).sort();

    expect(enErrorKeys).toEqual(expectedErrorKeys);
    expect(zhErrorKeys).toEqual(expectedErrorKeys);

    for (const code of ALL_ERROR_CODES) {
      const enMsg = enFlat.get(`errors.${code}`);
      const zhMsg = zhFlat.get(`errors.${code}`);
      expect(enMsg?.trim().length ?? 0, `Missing en-US errors.${code}`).toBeGreaterThan(0);
      expect(zhMsg?.trim().length ?? 0, `Missing zh-CN errors.${code}`).toBeGreaterThan(0);
    }
  });

  it("interpolates parameterized errors cleanly in both en-US and zh-CN with zero leftover placeholders", async () => {
    const cases: Array<{
      code: (typeof ALL_ERROR_CODES)[number];
      params: Record<string, string>;
      expectedTokens: string[];
    }> = [
      {
        code: "TIMEZONE_MISMATCH",
        params: { profile_tz: "Europe/Berlin", proxy_tz: "America/New_York" },
        expectedTokens: ["Europe/Berlin", "America/New_York"],
      },
      {
        code: "INVALID_PROXY_FORMAT",
        params: { line: "4", reason: "invalid port" },
        expectedTokens: ["4", "invalid port"],
      },
      {
        code: "PROXY_AUTH_FAILED",
        params: { host: "198.51.100.4", port: "1080" },
        expectedTokens: ["198.51.100.4", "1080"],
      },
      {
        code: "KERNEL_IN_USE",
        params: { version: "v159.0-beta.43", count: "3" },
        expectedTokens: ["v159.0-beta.43", "3"],
      },
      {
        code: "PROFILE_ALREADY_RUNNING",
        params: { profile_id: "prof-42", pid: "9912" },
        expectedTokens: ["prof-42", "9912"],
      },
      {
        code: "ZIP_SLIP_DETECTED",
        params: { entry: "../../etc/passwd" },
        expectedTokens: ["../../etc/passwd"],
      },
    ];

    for (const testCase of cases) {
      const err = new CfmAppError(testCase.code, testCase.params);

      await changeAppLanguage("en-US");
      const enRendered = formatAppError(i18n.t.bind(i18n), err);
      expect(enRendered).not.toMatch(/\{\{.*?\}\}/);
      for (const token of testCase.expectedTokens) {
        expect(enRendered).toContain(token);
      }

      await changeAppLanguage("zh-CN");
      const zhRendered = formatAppError(i18n.t.bind(i18n), err);
      expect(zhRendered).not.toMatch(/\{\{.*?\}\}/);
      for (const token of testCase.expectedTokens) {
        expect(zhRendered).toContain(token);
      }

      expect(zhRendered).not.toEqual(enRendered);
    }
  });

  it("scrubs unresolved placeholders when a param is omitted and never returns bare 'Error occurred'", async () => {
    await changeAppLanguage("en-US");
    const rendered = formatAppError(
      i18n.t.bind(i18n),
      new CfmAppError("TIMEZONE_MISMATCH", {})
    );
    expect(rendered).not.toMatch(/\{\{.*?\}\}/);
    expect(rendered).toContain("—");
    expect(rendered).not.toBe("Error occurred");
  });

  it("resolves OS locale auto-detection and supports instant live changeAppLanguage hot-switch", async () => {
    mockNavigatorLanguages("zh-CN", ["zh-CN", "en-US"]);
    expect(resolveLanguage("auto")).toBe("zh-CN");

    mockNavigatorLanguages("zh-TW", ["zh-TW"]);
    expect(resolveLanguage("auto")).toBe("zh-CN");

    mockNavigatorLanguages("en-US", ["en-US"]);
    expect(resolveLanguage("auto")).toBe("en-US");

    mockNavigatorLanguages("fr-FR", ["fr-FR"]);
    expect(resolveLanguage("auto")).toBe("en-US");

    expect(resolveLanguage("zh-CN")).toBe("zh-CN");
    expect(resolveLanguage("en-US")).toBe("en-US");

    const switchedZh = await changeAppLanguage("zh-CN");
    expect(switchedZh).toBe("zh-CN");
    expect(i18n.language).toBe("zh-CN");
    expect(document.documentElement.lang).toBe("zh-CN");
    expect(i18n.t("settings.title")).toBe("设置");

    const switchedEn = await changeAppLanguage("en-US");
    expect(switchedEn).toBe("en-US");
    expect(i18n.language).toBe("en-US");
    expect(document.documentElement.lang).toBe("en-US");
    expect(i18n.t("settings.title")).toBe("Settings");
  });

  it("formats engine-scoped KERNEL_NOT_INSTALLED and KERNEL_NOT_FOUND without blaming Camoucat for Chromium profiles", async () => {
    await changeAppLanguage("zh-CN");
    const crMissingZh = formatAppError(
      i18n.t.bind(i18n),
      new CfmAppError("KERNEL_NOT_INSTALLED", { engine: "chromium" })
    );
    expect(crMissingZh).toContain("Chromium");
    expect(crMissingZh).not.toContain("Camoucat");

    const fxMissingZh = formatAppError(
      i18n.t.bind(i18n),
      new CfmAppError("KERNEL_NOT_INSTALLED", { engine: "camoufox" })
    );
    expect(fxMissingZh).toContain("Camoucat");

    const genericMissingZh = formatAppError(
      i18n.t.bind(i18n),
      new CfmAppError("KERNEL_NOT_INSTALLED")
    );
    expect(genericMissingZh).not.toContain("Camoucat");

    await changeAppLanguage("en-US");
    const crNotFoundEn = formatAppError(
      i18n.t.bind(i18n),
      new CfmAppError("KERNEL_NOT_FOUND", { engine: "chromium", version: "apostate-155.0.8059.31" })
    );
    expect(crNotFoundEn).toContain("Chromium");
    expect(crNotFoundEn).toContain("apostate-155.0.8059.31");
    expect(crNotFoundEn).not.toContain("Camoucat");
  });

  it("explains a stale vault without reporting corruption or exposing backend tokens", async () => {
    const err = new CfmAppError("VALIDATION_FAILED", {
      field: "vault",
      reason: "vault_changed_reopen",
    });

    await changeAppLanguage("zh-CN");
    const zh = formatAppError(i18n.t.bind(i18n), err);
    expect(zh).toContain("保险库设置");
    expect(zh).toContain("彻底退出");
    expect(zh).not.toMatch(/损坏|vault_changed_reopen/);

    await changeAppLanguage("en-US");
    const en = formatAppError(i18n.t.bind(i18n), err);
    expect(en).toContain("Vault settings");
    expect(en).toContain("reopen");
    expect(en).not.toMatch(/corrupted|vault_changed_reopen/);
  });

  it("formats VALIDATION_FAILED(not_in_trash) into friendly copy without exposing raw field or reason tokens", async () => {
    const err = new CfmAppError("VALIDATION_FAILED", {
      field: "profile_id",
      reason: "not_in_trash",
    });

    await changeAppLanguage("zh-CN");
    const zhRendered = formatAppError(i18n.t.bind(i18n), err);
    expect(zhRendered).not.toContain("profile_id");
    expect(zhRendered).not.toContain("not_in_trash");
    expect(zhRendered).toContain("回收站");

    await changeAppLanguage("en-US");
    const enRendered = formatAppError(i18n.t.bind(i18n), err);
    expect(enRendered).not.toContain("profile_id");
    expect(enRendered).not.toContain("not_in_trash");
    expect(enRendered).toContain("Trash");
  });
});

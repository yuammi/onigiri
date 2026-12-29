import i18n from "i18next";
import { initReactI18next } from "react-i18next";
import enUS from "./locales/en-US.json";
import zhCN from "./locales/zh-CN.json";

export const SUPPORTED_LANGUAGES = ["en-US", "zh-CN"] as const;
export type SupportedLanguage = (typeof SUPPORTED_LANGUAGES)[number];

export const resources = {
  "en-US": { translation: enUS },
  "zh-CN": { translation: zhCN },
} as const;

export function detectSystemLanguage(): SupportedLanguage {
  if (typeof navigator === "undefined") {
    return "en-US";
  }
  const candidates = [
    ...(Array.isArray(navigator.languages) ? navigator.languages : []),
    navigator.language,
  ].filter((lang): lang is string => typeof lang === "string" && lang.length > 0);

  for (const lang of candidates) {
    if (lang.toLowerCase().startsWith("zh")) {
      return "zh-CN";
    }
    if (lang.toLowerCase().startsWith("en")) {
      return "en-US";
    }
  }
  return "en-US";
}

export function resolveLanguage(setting: string | null | undefined): SupportedLanguage {
  if (!setting || setting === "auto") {
    return detectSystemLanguage();
  }
  const normalized = setting.trim().toLowerCase();
  if (normalized.startsWith("zh")) {
    return "zh-CN";
  }
  return "en-US";
}

const initialLanguage = detectSystemLanguage();

if (!i18n.isInitialized) {
  void i18n.use(initReactI18next).init({
    resources,
    lng: initialLanguage,
    fallbackLng: "en-US",
    supportedLngs: [...SUPPORTED_LANGUAGES],
    interpolation: {
      escapeValue: false,
    },
    react: {
      useSuspense: false,
    },
  });
}

if (typeof document !== "undefined") {
  document.documentElement.lang = initialLanguage;
}

export async function changeAppLanguage(
  setting: string | null | undefined
): Promise<SupportedLanguage> {
  const resolved = resolveLanguage(setting);
  if (i18n.language !== resolved) {
    await i18n.changeLanguage(resolved);
  }
  if (typeof document !== "undefined") {
    document.documentElement.lang = resolved;
  }
  return resolved;
}

export default i18n;

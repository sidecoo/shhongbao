import { en, type MessageKey, type Messages } from "./en.js";
import { zhTW } from "./zh-TW.js";

export type Locale = "en" | "zh-TW";
export type { MessageKey, Messages };

const LOCALE_KEY = "shhongbao.locale.v1";
const DICTS: Record<Locale, Messages> = { en, "zh-TW": zhTW };

export function loadInitialLocale(): Locale {
  try {
    const saved = typeof localStorage !== "undefined" ? localStorage.getItem(LOCALE_KEY) : null;
    if (saved === "en" || saved === "zh-TW") return saved;
  } catch {
    // ignore
  }
  return "en";
}

export function saveLocale(locale: Locale): void {
  try {
    if (typeof localStorage !== "undefined") localStorage.setItem(LOCALE_KEY, locale);
  } catch {
    // ignore
  }
  if (typeof document !== "undefined") {
    document.documentElement.lang = locale;
  }
}

export function t(locale: Locale, key: MessageKey, vars?: Record<string, string | number>): string {
  let out = DICTS[locale][key];
  if (vars) {
    for (const [k, v] of Object.entries(vars)) {
      out = out.replaceAll(`{${k}}`, String(v));
    }
  }
  return out;
}

export const ALL_LOCALES = { en, "zh-TW": zhTW } as const;

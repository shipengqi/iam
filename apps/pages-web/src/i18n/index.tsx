// 轻量 i18n：React Context + 类型安全的 t()。零第三方依赖，仅支持 zh-CN / en-US。
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { enUS, zhCN, type MessageKey } from "./messages";

export type Locale = "zh-CN" | "en-US";
export const DEFAULT_LOCALE: Locale = "zh-CN";
export const LOCALES: Locale[] = ["zh-CN", "en-US"];

const dictionaries: Record<Locale, Record<MessageKey, string>> = {
  "zh-CN": zhCN,
  "en-US": enUS,
};

const STORAGE_KEY = "iam-locale";

function normalizeLocale(value: string | null | undefined): Locale | null {
  if (!value) return null;
  const tag = value.toLowerCase();
  if (tag.startsWith("zh")) return "zh-CN";
  if (tag.startsWith("en")) return "en-US";
  return null;
}

function urlLocale(): Locale | null {
  if (typeof window === "undefined") return null;
  const params = new URLSearchParams(window.location.search);
  return normalizeLocale(params.get("lang") || params.get("locale"));
}

/**
 * 语言选择优先级：URL 参数 > localStorage 手动选择 > 租户配置的 locale > 浏览器语言 > 默认中文。
 * 租户只声明可用语言列表时，取第一个受支持项作为默认。
 */
function detectLocale(brandLocales?: string[]): Locale {
  const fromURL = urlLocale();
  if (fromURL) return fromURL;
  if (typeof window !== "undefined") {
    const stored = normalizeLocale(window.localStorage.getItem(STORAGE_KEY));
    if (stored) return stored;
  }
  const fromBrand = brandLocales?.map(normalizeLocale).find((item): item is Locale => item !== null);
  if (fromBrand) return fromBrand;
  if (typeof navigator !== "undefined") {
    const fromBrowser = normalizeLocale(navigator.language);
    if (fromBrowser) return fromBrowser;
  }
  return DEFAULT_LOCALE;
}

function applyDocumentLocale(locale: Locale) {
  if (typeof document === "undefined") return;
  document.documentElement.lang = locale;
  document.title = dictionaries[locale]["app.title"];
}

type Translate = (key: MessageKey, vars?: Record<string, string | number>) => string;

interface I18nValue {
  locale: Locale;
  setLocale: (locale: Locale) => void;
  t: Translate;
}

const I18nContext = createContext<I18nValue | null>(null);

export function I18nProvider({ children, brandLocales }: { children: ReactNode; brandLocales?: string[] }) {
  const [locale, setLocaleState] = useState<Locale>(() => detectLocale(brandLocales));
  const [brandReady, setBrandReady] = useState(false);

  // 品牌配置异步到达后，若用户尚未手动选择/URL 未指定语言，则采用租户声明的默认语言。
  useEffect(() => {
    if (brandLocales && brandLocales.length > 0) setBrandReady(true);
  }, [brandLocales]);

  useEffect(() => {
    if (!brandReady || urlLocale() || window.localStorage.getItem(STORAGE_KEY)) return;
    const fromBrand = brandLocales?.map(normalizeLocale).find((item): item is Locale => item !== null);
    if (fromBrand) setLocaleState(fromBrand);
  }, [brandReady, brandLocales]);

  useEffect(() => {
    applyDocumentLocale(locale);
  }, [locale]);

  const setLocale = useCallback((next: Locale) => {
    setLocaleState(next);
    if (typeof window !== "undefined") window.localStorage.setItem(STORAGE_KEY, next);
  }, []);

  const t = useCallback<Translate>(
    (key, vars) => {
      let text: string = dictionaries[locale][key];
      if (vars) {
        for (const [name, value] of Object.entries(vars)) {
          text = text.replaceAll(`{${name}}`, String(value));
        }
      }
      return text;
    },
    [locale],
  );

  const value = useMemo<I18nValue>(() => ({ locale, setLocale, t }), [locale, setLocale, t]);
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nValue {
  const ctx = useContext(I18nContext);
  if (!ctx) throw new Error("useI18n must be used within I18nProvider");
  return ctx;
}

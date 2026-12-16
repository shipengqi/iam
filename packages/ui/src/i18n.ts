// 两个 Web 应用共用的轻量 i18n 核心：React Context + 类型安全的 t()。
// 边界：只负责 locale 探测/持久化/切换与文案查找；字典由宿主提供，
// 支持的语言集合由 locales.ts 单一声明，这里不重复一份。
// 子路径导出（@iam/ui/i18n），主入口保持纯 TS，Node 测试不受影响。

import { createContext, createElement, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { DEFAULT_LOCALE, LOCALES, resolveLocale, type Locale } from "./locales.ts";

export type { Locale };
export { DEFAULT_LOCALE, LOCALES };

export type Translate<Key extends string = string> = (key: Key, vars?: Record<string, string | number>) => string;

export interface I18nValue<Key extends string = string> {
  locale: Locale;
  setLocale: (locale: Locale) => void;
  t: Translate<Key>;
}

export interface I18nProviderProps<Key extends string> {
  children: ReactNode;
  dictionaries: Record<Locale, Record<Key, string>>;
  /** 租户声明的可用语言；用户未手动选择时作为默认。 */
  brandLocales?: string[];
  /** 需要同步 document.title 时传对应字典 key；不传则不改动标题。 */
  documentTitleKey?: Key;
  /** localStorage 键；不同应用各存各的选择。 */
  storageKey?: string;
  /** 供非 React 模块同步当前 locale（例如领域层直接调用翻译函数）。 */
  onLocaleChange?: (locale: Locale) => void;
}

function urlLocale(): Locale | null {
  if (typeof window === "undefined") return null;
  const params = new URLSearchParams(window.location.search);
  return resolveLocale(params.get("lang") || params.get("locale"));
}

/** 语言选择优先级：URL 参数 > localStorage > 租户配置 > 浏览器语言 > 默认中文。 */
export function detectLocale(storageKey: string, brandLocales?: string[]): Locale {
  const fromURL = urlLocale();
  if (fromURL) return fromURL;
  if (typeof window !== "undefined") {
    const stored = resolveLocale(readLocaleStorage(storageKey));
    if (stored) return stored;
  }
  const fromBrand = brandLocales?.map(resolveLocale).find((item): item is Locale => item !== null);
  if (fromBrand) return fromBrand;
  if (typeof navigator !== "undefined") {
    const fromBrowser = resolveLocale(navigator.language);
    if (fromBrowser) return fromBrowser;
  }
  return DEFAULT_LOCALE;
}

function readLocaleStorage(key: string): string | null {
  try { return typeof window === "undefined" ? null : window.localStorage.getItem(key); }
  catch { return null; }
}

// Context 内部统一用 string key；泛型只在使用侧提供编译期约束。
const I18nContext = createContext<I18nValue | null>(null);

export function I18nProvider<Key extends string>({
  children, dictionaries, brandLocales, documentTitleKey, storageKey = "iam-locale", onLocaleChange,
}: I18nProviderProps<Key>) {
  const [locale, setLocaleState] = useState<Locale>(() => detectLocale(storageKey, brandLocales));
  // Domain translations must agree with children on the very first render.
  onLocaleChange?.(locale);
  const [brandReady, setBrandReady] = useState(false);

  // 品牌配置异步到达后，若用户尚未手动选择/URL 未指定语言，则采用租户声明的默认语言。
  useEffect(() => {
    if (brandLocales && brandLocales.length > 0) setBrandReady(true);
  }, [brandLocales]);

  useEffect(() => {
    if (!brandReady || urlLocale() || readLocaleStorage(storageKey)) return;
    const fromBrand = brandLocales?.map(resolveLocale).find((item): item is Locale => item !== null);
    if (fromBrand) setLocaleState(fromBrand);
  }, [brandReady, brandLocales, storageKey]);

  useEffect(() => {
    onLocaleChange?.(locale);
  }, [locale, onLocaleChange]);

  useEffect(() => {
    if (typeof document === "undefined") return;
    document.documentElement.lang = locale;
    const title = documentTitleKey ? dictionaries[locale][documentTitleKey] : undefined;
    if (title) document.title = title;
  }, [locale, dictionaries, documentTitleKey]);

  const setLocale = useCallback((next: Locale) => {
    setLocaleState(next);
    onLocaleChange?.(next);
    try { if (typeof window !== "undefined") window.localStorage.setItem(storageKey, next); }
    catch { /* Privacy mode must not disable in-memory language switching. */ }
  }, [storageKey, onLocaleChange]);

  const t = useCallback<Translate>(
    (key, vars) => {
      let text: string = dictionaries[locale][key as Key] ?? String(key);
      if (vars) {
        for (const [name, value] of Object.entries(vars)) {
          text = text.replaceAll(`{${name}}`, String(value));
        }
      }
      return text;
    },
    [dictionaries, locale],
  );

  const value = useMemo<I18nValue>(() => ({ locale, setLocale, t }), [locale, setLocale, t]);
  return createElement(I18nContext.Provider, { value }, children);
}

export function useI18n<Key extends string = string>(): I18nValue<Key> {
  const ctx = useContext(I18nContext);
  if (!ctx) throw new Error("useI18n must be used within I18nProvider");
  return ctx as I18nValue<Key>;
}

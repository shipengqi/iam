// console-web 的 i18n 适配层：与 pages-web 同一形态（zhCN 真相源 + enUS 完整对应），
// 核心 Provider/useI18n 来自共享的 @iam/ui/i18n。领域层用导出的 t() 适配器跨过 React 边界。
import { createElement, type ReactNode } from "react";
import { sharedMessage } from "@iam/ui";
import {
  I18nProvider as SharedProvider,
  useI18n as useSharedI18n,
  type Locale,
  detectLocale,
} from "@iam/ui/i18n";
import { enUS, zhCN, type MessageKey } from "./messages.ts";

const dictionaries = { "zh-CN": zhCN, "en-US": enUS } as Record<Locale, Record<string, string>>;

let currentLocale: Locale = typeof window === "undefined" ? "zh-CN" : detectLocale("iam-console-locale");

/** 领域层翻译入口；共享视图文案（login / brand 等命名空间的 key）回落到 @iam/ui 的同一份字典。 */
export const t = (key: string, vars?: Record<string, string | number>): string => {
  const text = dictionaries[currentLocale][key];
  if (text === undefined) return sharedMessage(currentLocale, key);
  if (!vars) return text;
  return Object.entries(vars).reduce(
    (result, [name, value]) => result.replaceAll(`{${name}}`, String(value)), text,
  );
};

export function I18nProvider({ children }: { children: ReactNode }) {
  return createElement(SharedProvider, {
    children,
    dictionaries,
    storageKey: "iam-console-locale",
    onLocaleChange: (locale: Locale) => { currentLocale = locale; },
  });
}

export function useI18n() {
  return useSharedI18n<MessageKey>();
}

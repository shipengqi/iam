// pages-web 的 i18n 适配层：核心实现来自 @iam/ui/i18n，这里只绑定本站字典。
import type { ReactNode } from "react";
import { I18nProvider as SharedProvider, useI18n as useSharedI18n } from "@iam/ui/i18n";
import { enUS, zhCN, type MessageKey } from "./messages";

const dictionaries = { "zh-CN": zhCN, "en-US": enUS };

export function I18nProvider({ children, brandLocales }: { children: ReactNode; brandLocales?: string[] }) {
  return (
    <SharedProvider
      dictionaries={dictionaries}
      brandLocales={brandLocales}
      documentTitleKey="app.title"
      storageKey="iam-locale"
    >
      {children}
    </SharedProvider>
  );
}

export function useI18n() {
  return useSharedI18n<MessageKey>();
}

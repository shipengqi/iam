// 托管页错误态的唯一文案 seam：App 的 503、未知页面与渲染异常共用一个模块。
// 纯函数，页面与测试共用；UI 组件只负责把结果放进品牌卡片。

import type { MessageKey } from "./i18n/messages.ts";

export type ErrorKind = "config" | "unknown-page" | "unexpected";

export const ERROR_STATE_KEYS = {
  configTitle: "service.unavailable.title",
  configDetail: "service.unavailable.detail",
  configRetry: "service.unavailable.retry",
  unknownTitle: "error.pageNotFound.title",
  unknownDetail: "error.pageNotFound.detail",
  unexpectedTitle: "error.unexpected.title",
  unexpectedDetail: "error.unexpected.detail",
  retry: "common.retry",
  backToLogin: "common.backToLogin",
} as const;

export interface ErrorStateText {
  title: string;
  detail: string;
  /** 无可恢复动作时为 undefined，组件不渲染按钮。 */
  retry?: string;
}

export function errorStateText(kind: ErrorKind, t: (key: MessageKey) => string): ErrorStateText {
  switch (kind) {
    case "config":
      return {
        title: t(ERROR_STATE_KEYS.configTitle),
        detail: t(ERROR_STATE_KEYS.configDetail),
        retry: t(ERROR_STATE_KEYS.configRetry),
      };
    case "unknown-page":
      return {
        title: t(ERROR_STATE_KEYS.unknownTitle),
        detail: t(ERROR_STATE_KEYS.unknownDetail),
        retry: t(ERROR_STATE_KEYS.backToLogin),
      };
    case "unexpected":
      return {
        title: t(ERROR_STATE_KEYS.unexpectedTitle),
        detail: t(ERROR_STATE_KEYS.unexpectedDetail),
        retry: t(ERROR_STATE_KEYS.retry),
      };
  }
}

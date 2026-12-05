import { t } from "./i18n/index.ts";
// 控制台错误 seam：加载路径与写路径共用同一份语义，
// 页面拿到的是 {code, message} 而不是被拍平的字符串。
// 字段读取由 sdk-js 的 IAMError reader 唯一持有。

import {
  IAMError, errorClassOf, readIAMError,
  type IAMErrorClass, type IAMErrorView,
} from "@iam/sdk-js";

export interface ConsoleError extends IAMErrorView {}

export function toConsoleError(error: unknown, fallbackCode = "UNKNOWN"): ConsoleError {
  return readIAMError(error, fallbackCode, t("error.fallback"));
}

// 语义类别 → i18n key 的声明式映射，替代过去按 code 的 switch。
// 分流依据是 error-code module 的语义：权限不足、认证失效、状态不可用各有下一步动作；
// 服务端原文只在 validation / other 等安全类别展示。
const CONSOLE_MESSAGE_KEY: Record<IAMErrorClass, string | null> = {
  forbidden: "error.forbidden",
  reauthenticate: "error.unauthorized",
  authentication: "error.unauthorized",
  unavailable: "error.serviceUnavailable",
  challenge: null,
  throttled: null,
  validation: null,
  other: null,
};

export function describeConsoleError(error: ConsoleError): string {
  const key = CONSOLE_MESSAGE_KEY[errorClassOf(error.code)];
  return key ? t(key, { message: error.message }) : error.message;
}

// IAMError 从 sdk-js 重新导出，供测试与调用方做类型判断，保持单一来源。
export { IAMError };

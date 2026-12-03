import { t } from "./i18n/index.ts";
// 控制台错误 seam：加载路径与写路径共用同一份语义，
// 页面拿到的是 {code, message} 而不是被拍平的字符串。
// 字段读取由 sdk-js 的 IAMError reader 唯一持有。

import { IAMError, readIAMError, type IAMErrorView } from "@iam/sdk-js";

export interface ConsoleError extends IAMErrorView {}

export function toConsoleError(error: unknown, fallbackCode = "UNKNOWN"): ConsoleError {
  return readIAMError(error, fallbackCode, t("error.fallback"));
}

// 页面按 code 分流，而不是只读拍平后的 message：权限不足、认证失效和状态
// 不可用需要不同的下一步动作，服务端文案不应替 UI 决定这些语义。
export function describeConsoleError(error: ConsoleError): string {
  switch (error.code) {
    case "FORBIDDEN":
      return t("error.forbidden", { message: error.message });
    case "UNAUTHORIZED":
      return t("error.unauthorized", { message: error.message });
    case "STATE_UNAVAILABLE":
      return t("error.serviceUnavailable", { message: error.message });
    default:
      return error.message;
  }
}

// IAMError 从 sdk-js 重新导出，供测试与调用方做类型判断，保持单一来源。
export { IAMError };

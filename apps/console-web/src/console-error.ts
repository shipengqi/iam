import { t } from "./i18n/index.ts";
// 控制台错误 seam：加载路径与写路径共用同一份语义，
// 页面拿到的是 {code, message} 而不是被拍平的字符串。
// 字段读取由 sdk-js 的 IAMError reader 唯一持有。

import {
  IAMError, errorClassOf, publicTextClass, readIAMError,
  type IAMErrorClass, type IAMErrorCode, type IAMErrorView,
} from "@iam/sdk-js";
import type { MessageKey } from "./i18n/messages.ts";

const HOSTED_PAGE_MESSAGE_KEYS: Record<string, MessageKey> = {
  base_missing: "error.loginBaseMissing",
  base_invalid: "error.loginBaseInvalid",
  scheme: "error.loginBaseScheme",
  credentials: "error.loginBaseCredentials",
  placeholder: "error.loginBasePlaceholder",
  tenant_missing: "error.noTenant",
  client_missing: "error.loginRedirectFailed",
  redirect_uri_missing: "error.loginRedirectFailed",
  pkce_incomplete: "error.loginRedirectFailed",
};

/** Authentication UI translates SDK errors at render time, without server descriptions. */
export function authenticationErrorKey(error: unknown): MessageKey {
  const failure = readIAMError(error, "UNKNOWN", "");
  const details = failure.details as { code?: unknown; oauth_error?: unknown } | undefined;
  if (failure.code === "VALIDATION_ERROR" && typeof details?.code === "string") {
    return HOSTED_PAGE_MESSAGE_KEYS[details.code] ?? "error.loginRedirectFailed";
  }
  if (typeof details?.oauth_error === "string") {
    if (["access_denied", "login_required", "consent_required"].includes(details.oauth_error)) {
      return "error.authorizationDenied";
    }
    if (["server_error", "temporarily_unavailable"].includes(details.oauth_error)) {
      return "error.authorizationUnavailable";
    }
    return "error.authorizationFailed";
  }
  if (failure.code === "INVALID_GRANT") return "error.stateMismatch";
  if (failure.code === "TOKEN_EXCHANGE_FAILED") return "error.missingRefreshToken";
  return publicTextClass(failure.code) === "unavailable"
    ? "error.authorizationUnavailable" : "error.consoleLoginFailed";
}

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

// 少数 validation 错误有稳定且可执行的用户动作，此时不能露后端英文原文。
const CODE_MESSAGE_KEY: Partial<Record<IAMErrorCode, string>> = {
  ORG_DEPTH_LIMIT: "error.orgDepthLimit",
};

function messageVars(error: ConsoleError): Record<string, string | number> {
  const vars: Record<string, string | number> = { message: error.message };
  const details = error.details;
  if (details && typeof details === "object" && !Array.isArray(details)) {
    const max = (details as { max?: unknown }).max;
    if (typeof max === "number" || typeof max === "string") vars.max = max;
  }
  return vars;
}

export function describeConsoleError(error: ConsoleError): string {
  const key = CODE_MESSAGE_KEY[error.code] ?? CONSOLE_MESSAGE_KEY[errorClassOf(error.code)];
  if (!key) return error.message;
  const vars = messageVars(error);
  // 老响应没有 details.max 时仍给出可执行的提示，不把 {max} 原样渲染给用户。
  if (key === "error.orgDepthLimit" && vars.max === undefined) {
    return t("error.orgDepthLimitGeneric", vars);
  }
  return t(key, vars);
}

// IAMError 从 sdk-js 重新导出，供测试与调用方做类型判断，保持单一来源。
export { IAMError };

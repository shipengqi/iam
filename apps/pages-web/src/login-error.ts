// 登录失败文案的唯一分流点：按服务端 code 选 i18n key，不把服务端 message
// 放到未认证的 UI 上（它可能确认账号存在、锁定状态或泄露内部细节）。
// 纯模块，测试与页面共用同一接口。

import type { MessageKey } from "./i18n/messages.ts";

export const LOGIN_ERROR_KEYS = {
  accountLocked: "login.error.accountLocked",
  rateLimited: "login.error.rateLimited",
  unavailable: "login.error.serviceUnavailable",
  generic: "login.failed",
} as const;

export function loginErrorKey(code: string): MessageKey {
  switch (code) {
    case "ACCOUNT_LOCKED":
      return LOGIN_ERROR_KEYS.accountLocked;
    case "TOO_MANY_REQUESTS":
      return LOGIN_ERROR_KEYS.rateLimited;
    case "STATE_UNAVAILABLE":
      return LOGIN_ERROR_KEYS.unavailable;
    default:
      // 其余拒绝（含 FORBIDDEN / VALIDATION_ERROR）统一为通用文案，避免账号枚举。
      return LOGIN_ERROR_KEYS.generic;
  }
}

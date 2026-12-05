// 登录失败文案的唯一分流点：按 code 的语义类别选 i18n key，不把服务端 message
// 放到未认证的 UI 上（它可能确认账号存在、锁定状态或泄露内部细节）。
// 语义判定来自 sdk-js 的 error-code module；本文件只做「语义类别 → i18n key」映射。

import { publicTextClass, type PublicTextClass } from "@iam/sdk-js";
import type { MessageKey } from "./i18n/messages.ts";

export const LOGIN_ERROR_KEYS = {
  accountLocked: "login.error.accountLocked",
  rateLimited: "login.error.rateLimited",
  unavailable: "login.error.serviceUnavailable",
  generic: "login.failed",
} as const;

const KEY_BY_CLASS: Record<PublicTextClass, MessageKey> = {
  accountLocked: LOGIN_ERROR_KEYS.accountLocked,
  rateLimited: LOGIN_ERROR_KEYS.rateLimited,
  unavailable: LOGIN_ERROR_KEYS.unavailable,
  generic: LOGIN_ERROR_KEYS.generic,
};

export function loginErrorKey(code: string): MessageKey {
  return KEY_BY_CLASS[publicTextClass(code)];
}

// 未认证失败的唯一投影：code → 安全文案 key，永不携带服务端 message。
// 不变量：账号存在性、停用状态、恢复渠道有无都不能从公开文案推断；
// 未知 code 与 401 变体一律落意图通用文案，不把服务端原文带到 UI。

import { publicTextClass, type PublicTextClass } from "@iam/sdk-js";
import { MESSAGE_KEYS, type MessageKey } from "./messages.ts";
import type { AuthIntent } from "./ports.ts";

/** 每种意图的通用失败文案：未登记 code、认证/校验类错误的统一出口。 */
const INTENT_FAILURE_KEY: Record<AuthIntent["kind"], MessageKey> = {
  login: MESSAGE_KEYS.loginFailed,
  ldapLogin: MESSAGE_KEYS.loginFailed,
  forgotPassword: MESSAGE_KEYS.forgotFailed,
  resetPassword: MESSAGE_KEYS.resetFailed,
  verifyEmail: MESSAGE_KEYS.verifyFailed,
  resendVerification: MESSAGE_KEYS.resendFailed,
  register: MESSAGE_KEYS.registerFailed,
  mfa: MESSAGE_KEYS.mfaFailed,
  mfaEnroll: MESSAGE_KEYS.mfaEnrollFailed,
  mfaConfirm: MESSAGE_KEYS.mfaConfirmFailed,
  passkeyLogin: MESSAGE_KEYS.passkeyLoginFailed,
  passkeyRegister: MESSAGE_KEYS.passkeyRegisterFailed,
  passkeyRemove: MESSAGE_KEYS.passkeyDeleteFailed,
};

/** 与账号状态无关的安全文案，跨全部入口共用同一份字典 key。 */
const PUBLIC_TEXT_KEY: Record<PublicTextClass, MessageKey | null> = {
  accountLocked: MESSAGE_KEYS.accountLocked,
  rateLimited: MESSAGE_KEYS.rateLimited,
  unavailable: MESSAGE_KEYS.unavailable,
  generic: null,
};

/**
 * code + 意图 → 未认证 UI 唯一可见的文案 key。
 * 锁定/限流/不可用优先于意图通用文案；其余（含 VALIDATION_ERROR 与未知变体）
 * 落通用文案，账号状态差异在调用方不可观察。
 */
export function failureKeyOf(code: string, intent: AuthIntent["kind"]): MessageKey {
  if (code === "TENANT_NOT_FOUND" && intent === "login") return MESSAGE_KEYS.tenantNotFound;
  return PUBLIC_TEXT_KEY[publicTextClass(code)] ?? INTENT_FAILURE_KEY[intent];
}

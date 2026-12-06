// 状态机使用的 i18n key 契约：纯 TS、零依赖，宿主测试可经 @iam/sdk-react/messages 直接跨 seam 断言。

/**
 * module 会传给 AuthEffects.t 的全部 key。
 * 页面测试据此断言每个 key 都存在于 zhCN 字典。
 * 校验失败与认证失败使用不同 key：前者说明输入缺失，后者说明服务端拒绝。
 */
export const MESSAGE_KEYS = {
  loginFailed: "login.failed",
  tenantNotFound: "login.tenantNotFound",
  forgotFailed: "forgot.failed",
  resetFailed: "reset.failed",
  verifyFailed: "verify.failed",
  resendFailed: "verify.resendFailed",
  registerFailed: "register.failed",
  mfaFailed: "mfa.failed",
  passkeyLoginFailed: "passkey.loginFailed",
  passkeyRegisterFailed: "passkey.registerFailed",
  passkeyDeleteFailed: "passkey.deleteFailed",
  credentialRefreshFailed: "passkey.credentialsFailed",
  loginRequired: "login.credentialsRequired",
  resetTokenMissing: "reset.tokenMissing",
  verifyTokenMissing: "verify.tokenMissing",
  identifierRequired: "common.identifierRequired",
  resetPasswordRequired: "reset.passwordRequired",
  resetMismatch: "reset.mismatch",
  mfaCodeRequired: "mfa.codeRequired",
  mfaChallengeMissing: "mfa.challengeMissing",
  mfaEnrollFailed: "mfa.enrollFailed",
  mfaConfirmFailed: "mfa.confirmFailed",
  // 与账号状态无关的安全文案，跨 7 个未认证入口共用。
  accountLocked: "login.error.accountLocked",
  rateLimited: "login.error.rateLimited",
  unavailable: "login.error.serviceUnavailable",
} as const;

export type MessageKey = (typeof MESSAGE_KEYS)[keyof typeof MESSAGE_KEYS];

export const AUTH_MESSAGE_KEYS: readonly MessageKey[] = Object.freeze(Object.values(MESSAGE_KEYS));

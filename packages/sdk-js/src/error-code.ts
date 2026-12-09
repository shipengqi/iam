/**
 * 错误码词汇表：唯一拥有「code 联合 + code 语义」的 deep module。
 *
 * 四个生产者（OAuth 映射、envelope 透传、写事务意图、集合加载）产出的 code
 * 是一份共享词汇；三个消费者（管理面文案、未认证安全文案、TokenSession 的
 * 重试/重登判定）过去各自 switch 字符串，彼此互不相识且已经漂移：
 *   - session 的凭证判定仍在测 INVALID_GRANT，而 OAuth 早把它映射成 UNAUTHORIZED；
 *   - refresh-and-retry 要求 code 恰好等于 UNAUTHORIZED，401 带任何变体都静默跳过。
 *
 * 本 module 让 code 的语义只有一处定义：
 *   - IAMErrorCode：全部已知 code 的声明式联合（含派生态模板）；
 *   - errorClassOf：任意 code → 有限语义类别，未知 code 显式落 "other"；
 *   - isAuthenticationFailure(code, status)：401 家族判定，status 为权威信号，
 *     code 变体不再能让它静默失败。
 *
 * 不变量：
 *   - 这里只产出 code 与语义类别，不调用 t()；文案映射交给各 app 在渲染期完成。
 *   - 未认证 UI 的安全文案类别由 publicTextClass 决定，服务端 message 永不进入。
 *   - 新 code 必须登记到 IAM_ERROR_CODES 并给出语义，漏项编译期报错；运行期未知
 *     code 落 "other"，不隐式当作成功或认证失败。
 */

/** 服务端与 SDK 已登记的规范 code。新增 code 必须显式加入本联合。 */
export const IAM_ERROR_CODES = [
  // 传输 / 通用
  "UNAUTHORIZED",
  "FORBIDDEN",
  "VALIDATION_ERROR",
  "NOT_FOUND",
  "CONFLICT",
  "TENANT_CONTEXT_MISSING",
  "STATE_UNAVAILABLE",
  "INTERNAL_ERROR",
  "REQUEST_FAILED",
  "INVALID_RESPONSE",
  // 认证与认证未完成（均 401，但后续动作不同）
  "ACCOUNT_LOCKED",
  "TOO_MANY_REQUESTS",
  "NEEDS_MFA",
  "INVALID_MFA_CHALLENGE",
  "MFA_NOT_ENROLLED",
  "MFA_ENROLLMENT_REQUIRED",
  "MFA_RECOVERY_REQUIRED",
  "EMAIL_VERIFICATION_REQUIRED",
  "CAPTCHA_REQUIRED",
  "CAPTCHA_INVALID",
  "CAPTCHA_KIND_DISABLED",
  "INVALID_GRANT",
  "TOKEN_EXPIRED",
  "TOKEN_INVALID",
  "TOKEN_REVOKED",
  "TOKEN_MISSING",
  "SESSION_NOT_FOUND",
  "USER_DISABLED",
  "TENANT_MISMATCH",
  "TENANT_MISSING",
  "TENANT_NOT_FOUND",
  "TENANT_DISABLED",
  "TENANT_DELETED",
  "TENANT_REGION_MISMATCH",
  "AUTH_UNAVAILABLE",
  "INVALID_ID_TOKEN",
  "TOKEN_EXCHANGE_FAILED",
  "WEBAUTHN_CANCELLED",
  // 组织规则
  "ORG_HAS_CHILDREN",
  "ORG_HAS_USERS",
  "ORG_CYCLE",
  "ORG_DEPTH_LIMIT",
  // 本地兜底
  "AUTH_FAILED",
  "UNKNOWN",
] as const;

export type KnownIAMErrorCode = (typeof IAM_ERROR_CODES)[number];

/**
 * code 联合 = 已登记字面量 + 派生态模板。
 * 派生态允许 `${intent}.FAILED` / `${COLLECTION}.LOAD_FAILED` 等本地 code 保留机器码，
 * 但语义一律落 "other"——它们从不驱动 401 刷新或重登。
 */
export type IAMErrorCode =
  | KnownIAMErrorCode
  | `${string}.FAILED`
  | `${string}.OK`
  | `${string}.LOAD_FAILED`
  | (string & {});

/**
 * 语义类别：消费者唯一分流依据。有限、穷举、与具体 code 解耦。
 * - authentication：401 家族，刷新 access token 后重试有意义
 * - reauthenticate：凭证彻底失效，必须清会话重登
 * - unavailable：服务/状态不可确认，保留本地状态可重试（fail-closed 的用户侧表达）
 * - forbidden：已认证但越权，不刷新也不重登
 * - challenge：认证未完成（MFA / 邮箱验证），按 code 走挑战流程
 * - throttled：限流 / 锁定，可反馈但不能泄露账号状态
 * - validation：字段/规则校验，服务端原文可安全展示
 * - other：未登记或本地派生，展示调用方原文，不驱动认证动作
 */
export type IAMErrorClass =
  | "authentication"
  | "reauthenticate"
  | "unavailable"
  | "forbidden"
  | "challenge"
  | "throttled"
  | "validation"
  | "other";

/** code → 语义类别。satisfies 让新 code 漏登记语义时编译期报错。 */
const ERROR_CLASS = {
  UNAUTHORIZED: "reauthenticate",
  INVALID_GRANT: "reauthenticate",
  TOKEN_EXPIRED: "authentication",
  TOKEN_INVALID: "reauthenticate",
  TOKEN_REVOKED: "reauthenticate",
  TOKEN_MISSING: "reauthenticate",
  SESSION_NOT_FOUND: "reauthenticate",
  USER_DISABLED: "reauthenticate",
  TENANT_MISMATCH: "forbidden",
  TENANT_MISSING: "validation",
  TENANT_NOT_FOUND: "validation",
  TENANT_DISABLED: "reauthenticate",
  TENANT_DELETED: "reauthenticate",
  TENANT_REGION_MISMATCH: "forbidden",
  AUTH_UNAVAILABLE: "unavailable",
  STATE_UNAVAILABLE: "unavailable",
  INTERNAL_ERROR: "unavailable",
  REQUEST_FAILED: "unavailable",
  INVALID_RESPONSE: "unavailable",
  INVALID_ID_TOKEN: "reauthenticate",
  TOKEN_EXCHANGE_FAILED: "authentication",
  WEBAUTHN_CANCELLED: "validation",
  FORBIDDEN: "forbidden",
  VALIDATION_ERROR: "validation",
  NOT_FOUND: "validation",
  CONFLICT: "validation",
  TENANT_CONTEXT_MISSING: "validation",
  ACCOUNT_LOCKED: "throttled",
  TOO_MANY_REQUESTS: "throttled",
  NEEDS_MFA: "challenge",
  INVALID_MFA_CHALLENGE: "challenge",
  MFA_NOT_ENROLLED: "challenge",
  MFA_ENROLLMENT_REQUIRED: "challenge",
  MFA_RECOVERY_REQUIRED: "challenge",
  EMAIL_VERIFICATION_REQUIRED: "challenge",
  CAPTCHA_REQUIRED: "challenge",
  CAPTCHA_INVALID: "validation",
  CAPTCHA_KIND_DISABLED: "validation",
  ORG_HAS_CHILDREN: "validation",
  ORG_HAS_USERS: "validation",
  ORG_CYCLE: "validation",
  ORG_DEPTH_LIMIT: "validation",
  AUTH_FAILED: "reauthenticate",
  UNKNOWN: "other",
} as const satisfies Record<KnownIAMErrorCode, IAMErrorClass>;

/** 任意 code → 语义类别；未知与派生 code 显式落 "other"。 */
export function errorClassOf(code: string): IAMErrorClass {
  if (code in ERROR_CLASS) return ERROR_CLASS[code as KnownIAMErrorCode];
  return "other";
}

/**
 * TokenSession 刷新重试的判定：只有「access token 失效」才刷新，
 * 权限不足、认证未完成（MFA/邮箱验证）、限流、服务故障都不刷新。
 *
 * 已登记 code 按语义类别判定（不会被 status 反向推翻——NEEDS_MFA 即使带 401
 * 也是认证未完成，不是刷新信号）；未登记 code 落 other 时以 HTTP 401 兜底，
 * 这样服务端新增的 401 变体不会静默跳过 refresh-and-retry。
 */
export function isAuthenticationFailure(error: { code: string; status?: number }): boolean {
  const cls = errorClassOf(error.code);
  if (cls === "other") return error.status === 401;
  return cls === "authentication" || cls === "reauthenticate";
}

/**
 * 凭证是否彻底失效：refresh 路径据此清本地并触发 onExpired。
 * 与 isAuthenticationFailure 同样「语义优先、未知看 status」，
 * 差别在于 authentication（可刷新恢复）不算彻底失效，503 也不重登。
 */
export function isCredentialFailure(error: { code: string; status?: number }): boolean {
  const cls = errorClassOf(error.code);
  if (cls === "other") return error.status === 401;
  return cls === "reauthenticate";
}

/** 未认证 UI 可用的安全文案类别。服务端 message 永不进入这些类别。 */
export type PublicTextClass = "accountLocked" | "rateLimited" | "unavailable" | "generic";

/**
 * code → 安全文案类别。这是各未认证页面 switch 的唯一替代：
 * 只吃 code，不碰 message；具体 i18n key 由调用方在渲染期映射，module 不依赖任何 app 字典。
 */
export function publicTextClass(code: string): PublicTextClass {
  switch (errorClassOf(code)) {
    case "throttled":
      // ACCOUNT_LOCKED 与 TOO_MANY_REQUESTS 同属 throttled，但文案分锁定/限流；
      // 二者都不透露账号是否存在。
      return code === "ACCOUNT_LOCKED" ? "accountLocked" : "rateLimited";
    case "unavailable":
      return "unavailable";
    default:
      // authentication / reauthenticate / forbidden / challenge / validation / other
      // 一律通用文案，避免服务端原文或账号状态泄漏到未认证 UI。
      return "generic";
  }
}

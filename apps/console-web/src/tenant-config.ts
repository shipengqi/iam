// 租户配置的 wire 形状：与后端 domain.TenantConfig 一一对应。
// console 编辑 password、auth 的六个开关与 login 的全部字段；
// 其余未建模字段通过索引签名原样回传保留。

/** 托管登录页的验证码挑战类型，与 SDK 的 CaptchaMode 取值一致。 */
export type CaptchaMode = "image" | "behavior";

/** 可用于 MFA 的因子；与 domain.OrgMFAFactor* 一致。 */
export type MfaFactor = "totp" | "webauthn";

export const MFA_FACTORS: readonly MfaFactor[] = ["totp", "webauthn"];

/** auth 段：本页编辑 captcha_mode / require_mfa / require_verified_email /
 *  sso_enabled / sso_session_ttl / allow_register，其余字段只透传。 */
export interface TenantAuthConfig {
  captcha_mode: CaptchaMode;
  require_mfa?: boolean;
  require_verified_email?: boolean;
  sso_enabled?: boolean;
  sso_session_ttl?: number;
  allow_register?: boolean;
  /** ROPC 开关；当前 token 端点没有执行路径，页面只标注、不开放编辑。 */
  password_grant?: boolean;
  /** MFA 因子白名单；空值按服务端默认补齐。 */
  allowed_mfa_methods?: MfaFactor[];
  [key: string]: unknown;
}

/** login 段：失败保护与 MFA 待完成事务策略。 */
export interface TenantLoginConfig {
  captcha_after: number;
  max_failures: number;
  lock_minutes: number;
  backoff_factor: number;
  mfa_challenge_ttl_seconds: number;
  mfa_challenge_max_attempts: number;
  [key: string]: unknown;
}

/** 后端 GET/PUT /api/v1/tenants/me/config 的完整请求/响应体。 */
export interface TenantConfig {
  auth: TenantAuthConfig;
  password: TenantPasswordConfig;
  login: TenantLoginConfig;
}

/** 后端 password_policy 列解析后的字段。 */
export interface TenantPasswordConfig {
  min_length: number;
  max_length: number;
  require_upper: boolean;
  require_lower: boolean;
  require_digit: boolean;
  require_symbol: boolean;
  check_leaked: boolean;
  reset_token_ttl_minutes: number;
}

/** 编辑表单使用的视图模型；wire 映射由 tenant-policy 模块收口。 */
export interface PasswordPolicyDraft {
  minLength: number;
  maxLength: number;
  requireUpper: boolean;
  requireLower: boolean;
  requireDigit: boolean;
  requireSymbol: boolean;
  checkLeaked: boolean;
  resetTokenTtlMinutes: number;
}

/** auth 段的可编辑视图模型。 */
export interface AuthPolicyDraft {
  captchaMode: CaptchaMode;
  requireMfa: boolean;
  requireVerifiedEmail: boolean;
  ssoEnabled: boolean;
  ssoSessionTtl: number;
  allowRegister: boolean;
  allowedMfaMethods: MfaFactor[];
}

/** login 段的可编辑视图模型。 */
export interface LoginPolicyDraft {
  captchaAfter: number;
  maxFailures: number;
  lockMinutes: number;
  backoffFactor: number;
  mfaChallengeTtlSeconds: number;
  mfaChallengeMaxAttempts: number;
}

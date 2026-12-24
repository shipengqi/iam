// 租户配置的 wire 形状：与后端 domain.TenantConfig 一一对应。
// console 编辑 password、auth 的六个开关与 login 的全部字段；
// 其余未建模字段通过索引签名原样回传保留。

/** 行为验证码子类型；与后端 domain 枚举一致。 */
export type CaptchaBehaviorType = "click" | "slide" | "rotate";

/** 字符图片难度；与后端 domain 枚举一致。 */
export type CaptchaImageDifficulty = "low" | "medium" | "high";

/** 可用于 MFA 的因子；与 domain.OrgMFAFactor* 一致。 */
export type MfaFactor = "totp" | "webauthn";

export const MFA_FACTORS: readonly MfaFactor[] = ["totp", "webauthn"];

/** 凭据寿命：id_token 寿命固定，wire 上只有 access 与 refresh 两项。 */
export interface TenantTokenConfig {
  access_ttl_seconds?: number;
  refresh_ttl_seconds?: number;
  [key: string]: unknown;
}

/** auth 段：本页编辑两组验证码开关 / require_mfa / require_verified_email /
 *  sso_enabled / sso_session_ttl / allow_register / token，其余字段只透传。 */
export interface TenantAuthConfig {
  captcha_image_enabled: boolean;
  captcha_behavior_enabled: boolean;
  captcha_behavior_type?: CaptchaBehaviorType;
  captcha_image_difficulty?: CaptchaImageDifficulty;
  captcha_ttl_seconds?: number;
  require_mfa?: boolean;
  require_verified_email?: boolean;
  consent_required?: boolean;
  require_pushed_authorization_requests?: boolean;
  sso_enabled?: boolean;
  sso_session_ttl?: number;
  allow_register?: boolean;
  /** 不支持 ROPC；字段仅随配置透传保留，页面只标注、不开放编辑。 */
  password_grant?: boolean;
  /** MFA 因子白名单；空值按服务端默认补齐。 */
  allowed_mfa_methods?: MfaFactor[];
  /** 凭据寿命；旧后端没有这一段，缺省按服务端默认补齐。 */
  token?: TenantTokenConfig;
  [key: string]: unknown;
}

/** login 段：失败保护与 MFA 待完成事务策略。 */
export interface TenantLoginConfig {
  behavior_captcha_after: number;
  max_failures: number;
  lock_minutes: number;
  backoff_factor: number;
  mfa_challenge_ttl_seconds: number;
  mfa_challenge_max_attempts: number;
  max_sessions?: number;
  idle_timeout_minutes?: number;
  absolute_timeout_minutes?: number;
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
  history_count?: number;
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
  historyCount?: number;
  resetTokenTtlMinutes: number;
}

/** 凭据寿命的可编辑视图模型（单位：秒）。 */
export interface TokenPolicyDraft {
  accessTtlSeconds: number;
  refreshTtlSeconds: number;
}

/** auth 段的可编辑视图模型。 */
export interface AuthPolicyDraft {
  captchaImageEnabled: boolean;
  captchaBehaviorEnabled: boolean;
  captchaBehaviorType: CaptchaBehaviorType;
  captchaImageDifficulty: CaptchaImageDifficulty;
  captchaTtlSeconds: number;
  requireMfa: boolean;
  requireVerifiedEmail: boolean;
  consentRequired?: boolean;
  requirePar?: boolean;
  ssoEnabled: boolean;
  ssoSessionTtl: number;
  allowRegister: boolean;
  allowedMfaMethods: MfaFactor[];
  token: TokenPolicyDraft;
}

/** login 段的可编辑视图模型。 */
export interface LoginPolicyDraft {
  behaviorCaptchaAfter: number;
  maxFailures: number;
  lockMinutes: number;
  backoffFactor: number;
  mfaChallengeTtlSeconds: number;
  mfaChallengeMaxAttempts: number;
  maxSessions?: number;
  idleTimeoutMinutes?: number;
  absoluteTimeoutMinutes?: number;
}

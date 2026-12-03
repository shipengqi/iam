// 租户配置的 wire 形状：与后端 domain.TenantConfig 一一对应。
// console 编辑 password、auth.captcha_mode 与 auth.require_mfa；其余 auth/login 字段原样回传保留。

/** 托管登录页的验证码挑战类型，与 SDK 的 CaptchaMode 取值一致。 */
export type CaptchaMode = "image" | "behavior";

/** auth 段中 captcha_mode / require_mfa 可编辑，其余字段只透传。 */
export interface TenantAuthConfig {
  captcha_mode: CaptchaMode;
  require_mfa?: boolean;
  require_verified_email?: boolean;
  [key: string]: unknown;
}

/** 后端 GET/PUT /api/v1/tenants/me/config 的完整请求/响应体。 */
export interface TenantConfig {
  auth: TenantAuthConfig;
  password: TenantPasswordConfig;
  login: Record<string, unknown>;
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
}

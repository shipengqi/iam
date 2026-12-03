// 租户配置的 wire 形状：与后端 domain.TenantConfig 一一对应。
// console 只编辑 password 段；auth/login 通过原样回传保留，绝不伪造默认值。

/** 后端 GET/PUT /api/v1/tenants/:id/config 的完整请求/响应体。 */
export interface TenantConfig {
  auth: Record<string, unknown>;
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

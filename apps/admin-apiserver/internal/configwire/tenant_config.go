package configwire

import "github.com/iam-platform/iam/packages/go/domain"

// tenantConfigFields 是全量策略 PUT 的唯一 wire 契约。
//
// 必填集合在这里显式声明，不再从 domain.TenantConfig 的 json tag 反射派生：
// 给领域结构加字段只改变 Go 类型，不会静默改变线上必填契约；新增字段要么
// 显式登记为可选（交给 WithDefaults），要么显式登记为必填（并更新调用方）。
// 漂移测试保证声明覆盖结构上所有字段，两种遗漏都会被发现。
var tenantConfigFields = []Field{
	{Name: "auth", Required: true, Children: []Field{
		{Name: "sso_enabled", Required: true, Validate: boolean},
		{Name: "sso_session_ttl", Required: true, Validate: integer},
		{Name: "allow_register", Required: true, Validate: boolean},
		{Name: "require_mfa", Required: true, Validate: boolean},
		{Name: "require_verified_email", Required: true, Validate: boolean},
		{Name: "consent_required", Validate: boolean}, // 可选：缺省按 false（不强制同意）
		{Name: "password_grant", Required: true, Validate: boolean},
		// 两个开关必须显式提交：false 是有意义的「关闭」，不能由零值回填猜出来。
		{Name: "captcha_image_enabled", Required: true, Validate: boolean},
		{Name: "captcha_behavior_enabled", Required: true, Validate: boolean},
		// 枚举与区间由 domain.Validate 权威判定。
		{Name: "captcha_behavior_type", Validate: text(0)},
		{Name: "captcha_image_difficulty", Validate: text(0)},
		{Name: "captcha_ttl_seconds", Validate: integer},
		{Name: "allowed_mfa_methods", Validate: textList(0, 0)},
		{Name: "features", Validate: boolMap(0)},
		{Name: "custom_claims", Validate: textMap(0, 0, 0)},
		// PAR 开关可选：缺省由 domain.WithDefaults 回填 true（fail-closed）。
		{Name: "require_pushed_authorization_requests", Validate: boolean},
		// 凭据寿命：两个字段都可选，缺省由 domain.WithDefaults 回填安全基线，
		// 取值区间与 access/refresh 的关系约束由 domain.TokenPolicy.Validate 拥有。
		{Name: "token", Children: []Field{
			{Name: "access_ttl_seconds", Validate: integer},
			{Name: "refresh_ttl_seconds", Validate: integer},
		}},
	}},
	{Name: "password", Required: true, Children: []Field{
		{Name: "min_length", Required: true, Validate: integer},
		{Name: "max_length", Required: true, Validate: integer},
		{Name: "require_upper", Required: true, Validate: boolean},
		{Name: "require_lower", Required: true, Validate: boolean},
		{Name: "require_digit", Required: true, Validate: boolean},
		{Name: "require_symbol", Required: true, Validate: boolean},
		{Name: "check_leaked", Required: true, Validate: boolean},
		{Name: "history_count", Validate: integer}, // 可选：缺省按默认 5，显式 0 关闭历史校验
		{Name: "reset_token_ttl_minutes", Required: true, Validate: integer},
	}},
	{Name: "login", Required: true, Children: []Field{
		{Name: "behavior_captcha_after", Required: true, Validate: integer},
		{Name: "max_failures", Required: true, Validate: integer},
		{Name: "lock_minutes", Required: true, Validate: integer},
		{Name: "backoff_factor", Required: true, Validate: integer},
		{Name: "mfa_challenge_ttl_seconds", Required: true, Validate: integer},
		{Name: "mfa_challenge_max_attempts", Required: true, Validate: integer},
		{Name: "session_policy", Required: true, Validate: text(20)},
		{Name: "max_sessions", Required: true, Validate: integer},
		{Name: "idle_timeout_minutes", Required: true, Validate: integer},
		{Name: "absolute_timeout_minutes", Required: true, Validate: integer},
	}},
}

// TenantConfigFields 返回契约副本，供漂移测试核对声明与领域结构是否同步。
func TenantConfigFields() []Field { return append([]Field(nil), tenantConfigFields...) }

// DecodeTenantConfig 解码一次全量策略替换。
// 这里只负责 wire 形状与必填事实；取值合法性的唯一权威仍是
// domain.TenantConfig.Validate，归一化仍由 WithDefaults 拥有。
func DecodeTenantConfig(raw []byte) (domain.TenantConfig, error) {
	var cfg domain.TenantConfig
	if err := Decode(raw, "policy", tenantConfigFields, &cfg); err != nil {
		return domain.TenantConfig{}, err
	}
	return cfg, nil
}

package domain

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// AuthPolicy 控制认证相关功能开关，由租户自助配置。
type AuthPolicy struct {
	SSOEnabled           bool   `json:"sso_enabled"`            // 是否启用 SSO 静默认证（prompt=none）
	SSOSessionTTL        int    `json:"sso_session_ttl"`        // SSO Session 时长（秒），默认 43200（12h）
	AllowRegister        bool   `json:"allow_register"`         // 是否允许自助注册
	RequireMFA           bool   `json:"require_mfa"`            // 是否强制 MFA
	RequireVerifiedEmail bool   `json:"require_verified_email"` // 是否要求邮箱验证后才能登录与找回
	ConsentRequired      bool   `json:"consent_required"`       // 跨应用首次授权/新增 scope 时展示同意页
	PasswordGrant        bool   `json:"password_grant"`         // 是否允许 Resource Owner Password Credentials
	// CaptchaImageEnabled 是常驻门槛：开启后每次登录都要输入字符图片验证码。
	CaptchaImageEnabled bool `json:"captcha_image_enabled"`
	// CaptchaBehaviorEnabled 是风险挑战：开启后命中风险规则时追加一次行为验证码。
	CaptchaBehaviorEnabled bool `json:"captcha_behavior_enabled"`
	// CaptchaBehaviorType 仅 CaptchaBehaviorEnabled 时生效：click / slide / rotate。
	CaptchaBehaviorType string `json:"captcha_behavior_type"`
	// CaptchaImageDifficulty 仅 CaptchaImageEnabled 时生效：low / medium / high。
	CaptchaImageDifficulty string `json:"captcha_image_difficulty"`
	// CaptchaTTLSeconds 是两种验证码共用的挑战有效期（秒），默认 300，范围 60-600。
	CaptchaTTLSeconds int `json:"captcha_ttl_seconds"`
	// AllowedMFAMethods 是租户允许的 MFA 因子白名单；空值按 DefaultTenantConfig 补齐。
	// 值域与 domain.OrgMFAFactor* 一致：totp / webauthn。
	AllowedMFAMethods []string `json:"allowed_mfa_methods,omitempty"`

	// Features 租户级功能开关（企业定制），供登录页与前端按租户渐进开放。
	Features map[string]bool `json:"features,omitempty"`
	// CustomClaims 注入到 access/ID token 的自定义标量声明（值限字符串）。
	CustomClaims map[string]string `json:"custom_claims,omitempty"`

	// RequirePushedAuthorizationRequests 控制 /oauth2/authorize 是否只接受
	// PAR 的 request_uri（RFC 9126 / FAPI 2.0）。nil 表示未配置，按默认 true
	// 处理——指针是必须的：布尔零值无法区分「未指定」与「显式关闭」，
	// 而缺省必须是 fail-closed 的 true。
	RequirePushedAuthorizationRequests *bool `json:"require_pushed_authorization_requests,omitempty"`

	// Token 控制签发给客户端的凭据寿命；零值表示未配置，按默认值处理。
	Token TokenPolicy `json:"token"`
}

// PARRequired 返回生效的 PAR 强制开关；未配置时为 true（fail-closed）。
func (p AuthPolicy) PARRequired() bool {
	if p.RequirePushedAuthorizationRequests == nil {
		return true
	}
	return *p.RequirePushedAuthorizationRequests
}

// SetPARRequired 显式写入 PAR 开关，供管理面与测试构造配置。
func (p *AuthPolicy) SetPARRequired(required bool) {
	p.RequirePushedAuthorizationRequests = &required
}

// TokenPolicy 是租户可配置的凭据寿命。
//
// 只覆盖 access 与 refresh：id_token 是「本次登录」的收据而不是会话凭据，
// 其寿命固定，不开放给租户——开放只会让人误以为能延长登录态。
type TokenPolicy struct {
	AccessTTLSeconds  int `json:"access_ttl_seconds"`  // 默认 900，范围 300–3600
	RefreshTTLSeconds int `json:"refresh_ttl_seconds"` // 默认 604800，范围 600–2592000 且 ≥ 2×access
}

const (
	// access 下限 300 秒给客户端「提前刷新」留出 5 倍余量：SDK 默认在剩余
	// 60 秒时主动刷新，TTL 再短会让每次请求都触发轮换。
	MinAccessTTLSeconds = 300
	// access 是无状态 JWT，撤销只能靠标记与代际，寿命越长泄露窗口越大。
	MaxAccessTTLSeconds     = 3600
	DefaultAccessTTLSeconds = 900

	// refresh 是轮换链的绝对寿命（轮换不续期），下限保证它至少能换两次 access。
	MinRefreshTTLSeconds     = 600
	MaxRefreshTTLSeconds     = 30 * 24 * 60 * 60
	DefaultRefreshTTLSeconds = 7 * 24 * 60 * 60
)

// MaxTokenRefreshTTL 是最长可配置 refresh 寿命的 Duration 形式。
//
// 撤销标记（会话/family/单 token）的保留期必须覆盖它：标记早于凭据消失，
// 会让已作废的轮换链在标记过期后复活。该常量是两个撤销实现派生 TTL 的唯一依据。
const MaxTokenRefreshTTL = time.Duration(MaxRefreshTTLSeconds) * time.Second

// AccessTTL 返回生效的 access token 寿命；未配置时为默认值。
func (p TokenPolicy) AccessTTL() time.Duration {
	seconds := p.AccessTTLSeconds
	if seconds <= 0 {
		seconds = DefaultAccessTTLSeconds
	}
	return time.Duration(seconds) * time.Second
}

// RefreshTTL 返回生效的 refresh token 寿命。
// 这是轮换链的绝对上限：后续轮换沿用原到期时间，不会因续期而延长。
func (p TokenPolicy) RefreshTTL() time.Duration {
	seconds := p.RefreshTTLSeconds
	if seconds <= 0 {
		seconds = DefaultRefreshTTLSeconds
	}
	return time.Duration(seconds) * time.Second
}

// Validate 校验凭据寿命。调用前必须已过 WithDefaults：这里的区间判断把
// 「未配置」当成非法值，归一化不是它的职责。
func (p TokenPolicy) Validate() error {
	if p.AccessTTLSeconds < MinAccessTTLSeconds || p.AccessTTLSeconds > MaxAccessTTLSeconds {
		return fmt.Errorf("access_ttl_seconds must be %d-%d", MinAccessTTLSeconds, MaxAccessTTLSeconds)
	}
	if p.RefreshTTLSeconds < MinRefreshTTLSeconds || p.RefreshTTLSeconds > MaxRefreshTTLSeconds {
		return fmt.Errorf("refresh_ttl_seconds must be %d-%d", MinRefreshTTLSeconds, MaxRefreshTTLSeconds)
	}
	// refresh 至少是 access 的两倍：否则 refresh 会先于它换来的 access 失效，
	// 客户端退化成「每次都要重新登录」，配置看起来合法、用起来是故障。
	if p.RefreshTTLSeconds < 2*p.AccessTTLSeconds {
		return fmt.Errorf("refresh_ttl_seconds must be at least twice access_ttl_seconds")
	}
	return nil
}

// PasswordPolicy 租户可配置的密码强度策略。
type PasswordPolicy struct {
	MinLength     int  `json:"min_length"`
	MaxLength     int  `json:"max_length"`
	RequireUpper  bool `json:"require_upper"`
	RequireLower  bool `json:"require_lower"`
	RequireDigit  bool `json:"require_digit"`
	RequireSymbol bool `json:"require_symbol"`
	CheckLeaked   bool `json:"check_leaked"`

	// HistoryCount 是改密时禁止重用的历史密码数量。指针用于区分
	// 「未指定」（nil → 默认 5）与显式 0（关闭历史校验）。
	HistoryCount *int `json:"history_count,omitempty"`

	// ResetTokenTTLMinutes 是密码重置令牌的有效期（分钟）。
	// 0 表示「未指定」，按默认值 15 处理，便于旧 JSON 自动补齐。
	ResetTokenTTLMinutes int `json:"reset_token_ttl_minutes"`
}

// MaxHistory 返回生效的历史密码数量。未配置时为默认 5，显式 0 表示关闭。
func (p PasswordPolicy) MaxHistory() int {
	if p.HistoryCount == nil {
		return 5
	}
	return *p.HistoryCount
}

// LoginPolicy 租户可配置的登录保护策略。
type LoginPolicy struct {
	// BehaviorCaptchaAfter 是行为验证码的失败次数触发阈值；0 表示关闭该规则。
	BehaviorCaptchaAfter int `json:"behavior_captcha_after"`
	MaxFailures          int `json:"max_failures"`   // 失败几次后锁定
	LockMinutes   int `json:"lock_minutes"`   // 锁定基准时长（分钟）
	BackoffFactor int `json:"backoff_factor"` // 递增倍数

	// 登录期 MFA 待完成事务的策略。0 表示「未指定」，按默认值处理。
	// 二者都在签发事务时固化进载荷，保证一次事务内策略一致。
	MFAChallengeTTLSeconds  int `json:"mfa_challenge_ttl_seconds"`  // 默认 300，范围 60–1800
	MFAChallengeMaxAttempts int `json:"mfa_challenge_max_attempts"` // 默认 5，范围 1–10

	// 会话策略（B5 / R-16）。SessionPolicy 只接受 "multi"，其他值校验拒绝；
	// MaxSessions 限制同一用户同时有效的会话数，超出时最旧会话失效。
	// IdleTimeoutMinutes / AbsoluteTimeoutMinutes 均为 0 时表示不启用额外超时
	// （SSO 自身的 SSOSessionTTL 仍生效）。
	SessionPolicy          string `json:"session_policy"`
	MaxSessions            int    `json:"max_sessions"`
	IdleTimeoutMinutes     int    `json:"idle_timeout_minutes"`
	AbsoluteTimeoutMinutes int    `json:"absolute_timeout_minutes"`
}

// SessionPolicyMulti 是本批唯一支持的会话策略值。
// one_per_device 依赖设备指纹，按 ARCHITECTURE §16.1 留在后续模块。
const SessionPolicyMulti = "multi"

// TenantConfig 汇总租户的全部可配置策略。
type TenantConfig struct {
	Auth     AuthPolicy     `json:"auth"`
	Password PasswordPolicy `json:"password"`
	Login    LoginPolicy    `json:"login"`
}

func intPtr(v int) *int { return &v }

// DefaultTenantConfig 返回安全基线默认值。
func DefaultTenantConfig() TenantConfig {
	return TenantConfig{
		Auth: AuthPolicy{
			SSOEnabled: true, SSOSessionTTL: 43200,
			AllowRegister: true, RequireMFA: false, RequireVerifiedEmail: true, PasswordGrant: false,
			CaptchaImageEnabled:    false,
			CaptchaBehaviorEnabled: true,
			CaptchaBehaviorType:    "click",
			CaptchaImageDifficulty: "low",
			CaptchaTTLSeconds:      300,
			AllowedMFAMethods:      []string{OrgMFAFactorTOTP, OrgMFAFactorWebAuthn},
			Features:               map[string]bool{}, CustomClaims: map[string]string{},
			Token: TokenPolicy{
				AccessTTLSeconds:  DefaultAccessTTLSeconds,
				RefreshTTLSeconds: DefaultRefreshTTLSeconds,
			},
		},
		Password: PasswordPolicy{
			MinLength: 8, MaxLength: 128,
			// NIST SP 800-63B：默认不强制字符类别组合，改为长度 + 泄露检测。
			// 复杂度项保留为租户可选开关，默认关闭。
			RequireUpper: false, RequireLower: false, RequireDigit: false,
			RequireSymbol: false, CheckLeaked: true,
			HistoryCount:         intPtr(5),
			ResetTokenTTLMinutes: 15,
		},
		Login: LoginPolicy{
			BehaviorCaptchaAfter: 3, MaxFailures: 5, LockMinutes: 15, BackoffFactor: 2,
			MFAChallengeTTLSeconds: 300, MFAChallengeMaxAttempts: 5,
			SessionPolicy: SessionPolicyMulti, MaxSessions: 10,
		},
	}
}

// ParseTenantConfig 从 tenants 表的三个 JSON 列解析配置。
// 空字符串或 {} 表示使用默认值；部分字段缺失时用默认值补齐。
func ParseTenantConfig(authJSON, passwordJSON, loginJSON string) (TenantConfig, error) {
	cfg := DefaultTenantConfig()
	if strings.TrimSpace(authJSON) != "" && authJSON != "{}" {
		if err := json.Unmarshal([]byte(authJSON), &cfg.Auth); err != nil {
			return cfg, fmt.Errorf("parse auth_policy: %w", err)
		}
	}
	if strings.TrimSpace(passwordJSON) != "" && passwordJSON != "{}" {
		if err := json.Unmarshal([]byte(passwordJSON), &cfg.Password); err != nil {
			return cfg, fmt.Errorf("parse password_policy: %w", err)
		}
	}
	if strings.TrimSpace(loginJSON) != "" && loginJSON != "{}" {
		if err := json.Unmarshal([]byte(loginJSON), &cfg.Login); err != nil {
			return cfg, fmt.Errorf("parse login_policy: %w", err)
		}
	}
	// 关键数值字段为 0 时用默认值补齐（JSON 未指定或显式 0）。
	return cfg.WithDefaults(), nil
}

// WithDefaults 把「未指定」的零值字段回填为安全基线默认值。
//
// 读路径与写路径都必须经过它，但原因不同：
//   - 读路径（ParseTenantConfig）：旧租户 JSON 缺字段时补齐，不需要数据迁移；
//   - 写路径（UpdateConfig）：调用方省略字段时 Go 会解出零值，若不先归一化，
//     Validate 的严格区间会把「未指定」误判成「非法值」而拒绝整个请求。
//
// 幂等：对已归一化的配置再调用一次不改变任何字段。
func (c TenantConfig) WithDefaults() TenantConfig {
	d := DefaultTenantConfig()
	if c.Auth.SSOSessionTTL <= 0 {
		c.Auth.SSOSessionTTL = d.Auth.SSOSessionTTL
	}
	// 布尔开关不做零值回填：false 是明确的「关闭」，必填性由 admin wire 保证。
	if c.Auth.CaptchaBehaviorType == "" {
		c.Auth.CaptchaBehaviorType = d.Auth.CaptchaBehaviorType
	}
	if c.Auth.CaptchaImageDifficulty == "" {
		c.Auth.CaptchaImageDifficulty = d.Auth.CaptchaImageDifficulty
	}
	if c.Auth.CaptchaTTLSeconds <= 0 {
		c.Auth.CaptchaTTLSeconds = d.Auth.CaptchaTTLSeconds
	}
	if len(c.Auth.AllowedMFAMethods) == 0 {
		c.Auth.AllowedMFAMethods = append([]string(nil), d.Auth.AllowedMFAMethods...)
	}
	// PAR 缺省为强制：nil 与显式 false 必须区分，因此这里只补 nil。
	if c.Auth.RequirePushedAuthorizationRequests == nil {
		required := d.Auth.PARRequired()
		c.Auth.RequirePushedAuthorizationRequests = &required
	}
	if c.Auth.Token.AccessTTLSeconds <= 0 {
		c.Auth.Token.AccessTTLSeconds = d.Auth.Token.AccessTTLSeconds
	}
	if c.Auth.Token.RefreshTTLSeconds <= 0 {
		c.Auth.Token.RefreshTTLSeconds = d.Auth.Token.RefreshTTLSeconds
	}
	if c.Password.MinLength <= 0 {
		c.Password.MinLength = d.Password.MinLength
	}
	if c.Password.MaxLength <= 0 {
		c.Password.MaxLength = d.Password.MaxLength
	}
	if c.Password.HistoryCount == nil {
		c.Password.HistoryCount = intPtr(d.Password.MaxHistory())
	}
	if c.Password.ResetTokenTTLMinutes <= 0 {
		c.Password.ResetTokenTTLMinutes = d.Password.ResetTokenTTLMinutes
	}
	if c.Login.BehaviorCaptchaAfter < 0 {
		c.Login.BehaviorCaptchaAfter = 0
	}
	if c.Login.MaxFailures <= 0 {
		c.Login.MaxFailures = d.Login.MaxFailures
	}
	if c.Login.LockMinutes <= 0 {
		c.Login.LockMinutes = d.Login.LockMinutes
	}
	if c.Login.BackoffFactor <= 0 {
		c.Login.BackoffFactor = d.Login.BackoffFactor
	}
	if c.Login.MFAChallengeTTLSeconds <= 0 {
		c.Login.MFAChallengeTTLSeconds = d.Login.MFAChallengeTTLSeconds
	}
	if c.Login.MFAChallengeMaxAttempts <= 0 {
		c.Login.MFAChallengeMaxAttempts = d.Login.MFAChallengeMaxAttempts
	}
	if strings.TrimSpace(c.Login.SessionPolicy) == "" {
		c.Login.SessionPolicy = d.Login.SessionPolicy
	}
	if c.Login.MaxSessions <= 0 {
		c.Login.MaxSessions = d.Login.MaxSessions
	}
	if c.Login.IdleTimeoutMinutes < 0 {
		c.Login.IdleTimeoutMinutes = 0
	}
	if c.Login.AbsoluteTimeoutMinutes < 0 {
		c.Login.AbsoluteTimeoutMinutes = 0
	}
	return c
}

// ToJSON 序列化为三个 JSON 列，供管理台更新配置。
func (c TenantConfig) ToJSON() (auth, password, login string, err error) {
	a, err := json.Marshal(c.Auth)
	if err != nil {
		return "", "", "", err
	}
	p, err := json.Marshal(c.Password)
	if err != nil {
		return "", "", "", err
	}
	l, err := json.Marshal(c.Login)
	if err != nil {
		return "", "", "", err
	}
	return string(a), string(p), string(l), nil
}

// Validate 校验配置合法性，防止管理员配出自相矛盾的策略。
func (c TenantConfig) Validate() error {
	if c.Password.MinLength < 4 || c.Password.MinLength > 64 {
		return fmt.Errorf("password min_length must be 4-64")
	}
	if c.Password.MaxLength < c.Password.MinLength || c.Password.MaxLength > 256 {
		return fmt.Errorf("password max_length invalid")
	}
	if c.Password.HistoryCount != nil && (*c.Password.HistoryCount < 0 || *c.Password.HistoryCount > 20) {
		return fmt.Errorf("history_count must be 0-20")
	}
	if c.Password.ResetTokenTTLMinutes < 5 || c.Password.ResetTokenTTLMinutes > 1440 {
		return fmt.Errorf("reset_token_ttl_minutes must be 5-1440")
	}
	if c.Login.BehaviorCaptchaAfter < 0 || c.Login.BehaviorCaptchaAfter > 20 {
		return fmt.Errorf("behavior_captcha_after must be 0-20")
	}
	if c.Login.MaxFailures < 1 || c.Login.MaxFailures > 50 {
		return fmt.Errorf("max_failures must be 1-50")
	}
	if c.Login.LockMinutes < 1 || c.Login.LockMinutes > 1440 {
		return fmt.Errorf("lock_minutes must be 1-1440")
	}
	// 上限 10 是防御性约束：过大的倍数会在若干轮后直接顶到 24h 上限，
	// 让「递增锁定」退化成「永久锁定」，与产品语义不符。
	if c.Login.BackoffFactor < 1 || c.Login.BackoffFactor > 10 {
		return fmt.Errorf("backoff_factor must be 1-10")
	}
	if c.Login.MFAChallengeTTLSeconds < 60 || c.Login.MFAChallengeTTLSeconds > 1800 {
		return fmt.Errorf("mfa_challenge_ttl_seconds must be 60-1800")
	}
	if c.Login.MFAChallengeMaxAttempts < 1 || c.Login.MFAChallengeMaxAttempts > 10 {
		return fmt.Errorf("mfa_challenge_max_attempts must be 1-10")
	}
	if c.Login.SessionPolicy != SessionPolicyMulti {
		return fmt.Errorf("session_policy must be %q", SessionPolicyMulti)
	}
	if c.Login.MaxSessions < 1 || c.Login.MaxSessions > 100 {
		return fmt.Errorf("max_sessions must be 1-100")
	}
	if c.Login.IdleTimeoutMinutes < 0 || c.Login.IdleTimeoutMinutes > 10080 {
		return fmt.Errorf("idle_timeout_minutes must be 0-10080")
	}
	if c.Login.AbsoluteTimeoutMinutes < 0 || c.Login.AbsoluteTimeoutMinutes > 10080 {
		return fmt.Errorf("absolute_timeout_minutes must be 0-10080")
	}
	if c.Login.AbsoluteTimeoutMinutes > 0 && c.Login.IdleTimeoutMinutes > 0 &&
		c.Login.AbsoluteTimeoutMinutes < c.Login.IdleTimeoutMinutes {
		return fmt.Errorf("absolute_timeout_minutes must not be less than idle_timeout_minutes")
	}
	if c.Auth.SSOSessionTTL < 300 || c.Auth.SSOSessionTTL > 604800 {
		return fmt.Errorf("sso_session_ttl must be 300-604800")
	}
	// 凭据寿命是安全边界：区间与 access/refresh 的关系约束都在 TokenPolicy 内，
	// 这里只负责在归一化之后触发一次。
	if err := c.Auth.Token.Validate(); err != nil {
		return err
	}
	switch c.Auth.CaptchaBehaviorType {
	case "click", "slide", "rotate":
	default:
		return fmt.Errorf("captcha_behavior_type must be click, slide or rotate")
	}
	switch c.Auth.CaptchaImageDifficulty {
	case "low", "medium", "high":
	default:
		return fmt.Errorf("captcha_image_difficulty must be low, medium or high")
	}
	if c.Auth.CaptchaTTLSeconds < 60 || c.Auth.CaptchaTTLSeconds > 600 {
		return fmt.Errorf("captcha_ttl_seconds must be 60-600")
	}
	if len(c.Auth.AllowedMFAMethods) == 0 {
		return fmt.Errorf("allowed_mfa_methods must not be empty")
	}
	for _, method := range c.Auth.AllowedMFAMethods {
		if method != OrgMFAFactorTOTP && method != OrgMFAFactorWebAuthn {
			return fmt.Errorf("allowed_mfa_methods contains unsupported value %q", method)
		}
	}
	reserved := map[string]bool{
		"iss": true, "sub": true, "aud": true, "exp": true, "iat": true,
		"jti": true, "sid": true, "tid": true, "org_id": true, "pv": true,
		"roles": true, "tenant_id": true, "custom": true,
	}
	for key := range c.Auth.CustomClaims {
		name := strings.ToLower(strings.TrimSpace(key))
		if name == "" || len(name) > 64 || reserved[name] {
			return fmt.Errorf("custom claim %q is invalid or reserved", key)
		}
	}
	for key := range c.Auth.Features {
		if strings.TrimSpace(key) == "" || len(key) > 64 {
			return fmt.Errorf("feature flag %q is invalid", key)
		}
	}
	return nil
}

// TenantFrom tenant struct 解析配置。
// 消费的三个策略 JSON 列正是 TenantColumns 中声明为策略承载的列；
// 版本递增判据不要在这里重述，统一走 TenantPolicyChanged。
func (t *Tenant) Config() (TenantConfig, error) {
	cfg, err := ParseTenantConfig(t.AuthPolicy, t.PasswordPolicy, t.LoginPolicy)
	if t.Kind == TenantPlatform {
		cfg.Auth.RequireMFA = true
		cfg.Auth.AllowRegister = false
		cfg.Auth.PasswordGrant = false
	}
	return cfg, err
}

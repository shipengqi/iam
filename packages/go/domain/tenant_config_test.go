package domain_test

import (
	"reflect"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
)

func TestDefaultTenantConfig(t *testing.T) {
	c := domain.DefaultTenantConfig()
	if !c.Auth.SSOEnabled || c.Password.MinLength != 8 || c.Login.BehaviorCaptchaAfter != 3 {
		t.Fatalf("defaults = %+v", c)
	}
	if c.Login.MFAChallengeTTLSeconds != 300 || c.Login.MFAChallengeMaxAttempts != 5 {
		t.Fatalf("MFA challenge defaults = %+v", c.Login)
	}
	if c.Password.ResetTokenTTLMinutes != 15 {
		t.Fatalf("reset TTL default = %d", c.Password.ResetTokenTTLMinutes)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("defaults should be valid: %v", err)
	}
}

func TestParseTenantConfigPartial(t *testing.T) {
	// 管理员只想关闭 SSO，其他全部用默认值
	c, err := domain.ParseTenantConfig(`{"sso_enabled":false}`, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if c.Auth.SSOEnabled {
		t.Fatal("SSO should be disabled")
	}
	if c.Auth.SSOSessionTTL != 43200 {
		t.Fatalf("SSO TTL default lost: %d", c.Auth.SSOSessionTTL)
	}
	if c.Password.MinLength != 8 {
		t.Fatalf("password default lost: %d", c.Password.MinLength)
	}
}

func TestParseTenantConfigPasswordStrength(t *testing.T) {
	// 管理员放宽密码策略：只要 6 位，不需要符号
	c, err := domain.ParseTenantConfig("",
		`{"min_length":6,"require_symbol":false,"require_upper":false}`, "")
	if err != nil {
		t.Fatal(err)
	}
	if c.Password.MinLength != 6 || c.Password.RequireSymbol || c.Password.RequireUpper {
		t.Fatalf("password policy = %+v", c.Password)
	}
	// 未指定的字段保持默认：复杂度默认关闭（NIST），泄露检测默认开启。
	if c.Password.RequireLower || c.Password.RequireDigit || c.Password.RequireSymbol ||
		!c.Password.CheckLeaked {
		t.Fatalf("unspecified fields should keep defaults: %+v", c.Password)
	}
}

func TestPasswordHistoryCountDistinguishesUnsetAndDisabled(t *testing.T) {
	if got := domain.DefaultTenantConfig().Password.MaxHistory(); got != 5 {
		t.Fatalf("default history count = %d, want 5", got)
	}
	c, err := domain.ParseTenantConfig("", `{"history_count":0}`, "")
	if err != nil {
		t.Fatal(err)
	}
	if c.Password.HistoryCount == nil || *c.Password.HistoryCount != 0 || c.Password.MaxHistory() != 0 {
		t.Fatalf("explicit zero must stay zero: %+v", c.Password)
	}
}

func TestParseTenantConfigLoginPolicy(t *testing.T) {
	c, err := domain.ParseTenantConfig("", "", `{"behavior_captcha_after":0,"max_failures":3,"lock_minutes":30}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Login.BehaviorCaptchaAfter != 0 || c.Login.MaxFailures != 3 || c.Login.LockMinutes != 30 {
		t.Fatalf("login policy = %+v", c.Login)
	}
	if c.Login.BackoffFactor != 2 {
		t.Fatalf("backoff default lost: %d", c.Login.BackoffFactor)
	}
}

func TestParseTenantConfigInvalidJSON(t *testing.T) {
	if _, err := domain.ParseTenantConfig("{bad", "", ""); err == nil {
		t.Fatal("invalid JSON should fail")
	}
}

func TestTenantConfigToJSONRoundTrip(t *testing.T) {
	c := domain.DefaultTenantConfig()
	c.Auth.SSOEnabled = false
	c.Password.MinLength = 12
	c.Login.BehaviorCaptchaAfter = 0
	a, p, l, err := c.ToJSON()
	if err != nil {
		t.Fatal(err)
	}
	got, err := domain.ParseTenantConfig(a, p, l)
	if err != nil {
		t.Fatal(err)
	}
	if got.Auth.SSOEnabled || got.Password.MinLength != 12 || got.Login.BehaviorCaptchaAfter != 0 {
		t.Fatalf("round trip = %+v", got)
	}
}

func TestTenantConfigValidation(t *testing.T) {
	c := domain.DefaultTenantConfig()
	c.Password.MinLength = 2
	if err := c.Validate(); err == nil {
		t.Fatal("min_length 2 should fail")
	}
	c = domain.DefaultTenantConfig()
	c.Auth.SSOSessionTTL = 60
	if err := c.Validate(); err == nil {
		t.Fatal("SSO TTL 60 should fail")
	}
	c = domain.DefaultTenantConfig()
	c.Login.BehaviorCaptchaAfter = -1
	if err := c.Validate(); err == nil {
		t.Fatal("negative captcha_after should fail")
	}
}

// 新增三个可配置项都必须有服务端区间；前端校验只是辅助。
func TestTenantConfigValidationNewFields(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*domain.TenantConfig)
	}{
		{"mfa ttl below 60", func(c *domain.TenantConfig) { c.Login.MFAChallengeTTLSeconds = 59 }},
		{"mfa ttl above 1800", func(c *domain.TenantConfig) { c.Login.MFAChallengeTTLSeconds = 1801 }},
		{"mfa attempts 0", func(c *domain.TenantConfig) { c.Login.MFAChallengeMaxAttempts = 0 }},
		{"mfa attempts above 10", func(c *domain.TenantConfig) { c.Login.MFAChallengeMaxAttempts = 11 }},
		{"reset ttl below 5", func(c *domain.TenantConfig) { c.Password.ResetTokenTTLMinutes = 4 }},
		{"reset ttl above 1440", func(c *domain.TenantConfig) { c.Password.ResetTokenTTLMinutes = 1441 }},
		{"backoff 0", func(c *domain.TenantConfig) { c.Login.BackoffFactor = 0 }},
		{"backoff above 10", func(c *domain.TenantConfig) { c.Login.BackoffFactor = 11 }},
	}
	for _, tc := range cases {
		cfg := domain.DefaultTenantConfig()
		tc.mutate(&cfg)
		if err := cfg.Validate(); err == nil {
			t.Fatalf("%s should fail validation", tc.name)
		}
	}

	// 边界值必须通过：60/1800、1/10、5/1440。
	for _, tt := range []int{60, 1800} {
		cfg := domain.DefaultTenantConfig()
		cfg.Login.MFAChallengeTTLSeconds = tt
		if err := cfg.Validate(); err != nil {
			t.Fatalf("mfa ttl %d should pass: %v", tt, err)
		}
	}
	for _, a := range []int{1, 10} {
		cfg := domain.DefaultTenantConfig()
		cfg.Login.MFAChallengeMaxAttempts = a
		if err := cfg.Validate(); err != nil {
			t.Fatalf("mfa attempts %d should pass: %v", a, err)
		}
	}
	for _, m := range []int{5, 1440} {
		cfg := domain.DefaultTenantConfig()
		cfg.Password.ResetTokenTTLMinutes = m
		if err := cfg.Validate(); err != nil {
			t.Fatalf("reset ttl %d should pass: %v", m, err)
		}
	}
}

// 显式 0 表示「未指定」：旧 JSON 与省略字段的 PUT 都要被回填，而不是报错。
func TestParseTenantConfigBackfillsExplicitZero(t *testing.T) {
	c, err := domain.ParseTenantConfig("", `{"reset_token_ttl_minutes":0}`, `{"mfa_challenge_ttl_seconds":0,"mfa_challenge_max_attempts":0}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Password.ResetTokenTTLMinutes != 15 {
		t.Fatalf("reset TTL = %d, want 15", c.Password.ResetTokenTTLMinutes)
	}
	if c.Login.MFAChallengeTTLSeconds != 300 || c.Login.MFAChallengeMaxAttempts != 5 {
		t.Fatalf("MFA challenge = %+v", c.Login)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("backfilled config must validate: %v", err)
	}
}

// 写路径：省略字段的 PUT 解出零值，WithDefaults 必须先归一化再校验。
func TestWithDefaultsNormalizesPartialWrite(t *testing.T) {
	// 模拟只提交 password.min_length 的请求体：其余字段都是 Go 零值。
	partial := domain.TenantConfig{Password: domain.PasswordPolicy{MinLength: 12}}
	normalized := partial.WithDefaults()
	if err := normalized.Validate(); err != nil {
		t.Fatalf("partial write should validate after WithDefaults: %v", err)
	}
	if normalized.Password.MinLength != 12 {
		t.Fatalf("explicit field overwritten: %d", normalized.Password.MinLength)
	}
	if normalized.Password.ResetTokenTTLMinutes != 15 || normalized.Login.MFAChallengeTTLSeconds != 300 {
		t.Fatalf("defaults not applied: %+v", normalized)
	}
	if normalized.Login.BehaviorCaptchaAfter != 0 {
		t.Fatalf("captcha_after 0 is meaningful (disabled) and must not be backfilled: %d", normalized.Login.BehaviorCaptchaAfter)
	}

	// 幂等：归一化两次结果相同（TenantConfig 含 map，不能直接用 !=）。
	if again := normalized.WithDefaults(); !reflect.DeepEqual(again, normalized) {
		t.Fatalf("WithDefaults is not idempotent:\n%+v\n%+v", normalized, again)
	}
}

func TestTenantConfigEnterpriseCustomization(t *testing.T) {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.Features = map[string]bool{"passkey": true, "beta_ui": false}
	cfg.Auth.CustomClaims = map[string]string{"department": "sales", "tier": "gold"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	authJSON, _, _, err := cfg.ToJSON()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := domain.ParseTenantConfig(authJSON, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Auth.Features["passkey"] != true || parsed.Auth.CustomClaims["tier"] != "gold" {
		t.Fatalf("roundtrip = %+v", parsed.Auth)
	}

	cfg.Auth.CustomClaims = map[string]string{"sub": "forged"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("reserved claim should fail")
	}
	delete(cfg.Auth.CustomClaims, "sub")
	cfg.Auth.Features = map[string]bool{"": true}
	if err := cfg.Validate(); err == nil {
		t.Fatal("empty feature key should fail")
	}
}

func TestTenantConfigMethod(t *testing.T) {
	tenant := &domain.Tenant{
		AuthPolicy:     `{"sso_enabled":false}`,
		PasswordPolicy: `{"min_length":10}`,
		LoginPolicy:    `{"max_failures":7}`,
	}
	c, err := tenant.Config()
	if err != nil {
		t.Fatal(err)
	}
	if c.Auth.SSOEnabled || c.Password.MinLength != 10 || c.Login.MaxFailures != 7 {
		t.Fatalf("config = %+v", c)
	}
}

func TestCaptchaConfigDefaults(t *testing.T) {
	c := domain.DefaultTenantConfig()
	if c.Auth.CaptchaImageEnabled || !c.Auth.CaptchaBehaviorEnabled ||
		c.Auth.CaptchaBehaviorType != "click" || c.Auth.CaptchaImageDifficulty != "low" ||
		c.Auth.CaptchaTTLSeconds != 300 || c.Login.BehaviorCaptchaAfter != 3 {
		t.Fatalf("captcha defaults = %+v", c.Auth)
	}
	// 旧租户 JSON 缺字段：字符串枚举与 TTL 补齐默认值；布尔 false 是明确的关闭。
	old, err := domain.ParseTenantConfig(`{"captcha_image_enabled":true,"captcha_behavior_enabled":false}`, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !old.Auth.CaptchaImageEnabled || old.Auth.CaptchaBehaviorEnabled ||
		old.Auth.CaptchaBehaviorType != "click" || old.Auth.CaptchaImageDifficulty != "low" ||
		old.Auth.CaptchaTTLSeconds != 300 {
		t.Fatalf("old tenant backfill = %+v", old.Auth)
	}
	if err := old.Validate(); err != nil {
		t.Fatalf("backfilled config must validate: %v", err)
	}
}

func TestCaptchaConfigValidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*domain.TenantConfig)
	}{
		{"unknown behavior type", func(c *domain.TenantConfig) { c.Auth.CaptchaBehaviorType = "drag" }},
		{"unknown difficulty", func(c *domain.TenantConfig) { c.Auth.CaptchaImageDifficulty = "extreme" }},
		{"ttl below 60", func(c *domain.TenantConfig) { c.Auth.CaptchaTTLSeconds = 59 }},
		{"ttl above 600", func(c *domain.TenantConfig) { c.Auth.CaptchaTTLSeconds = 601 }},
	} {
		cfg := domain.DefaultTenantConfig()
		tc.mutate(&cfg)
		if err := cfg.Validate(); err == nil {
			t.Fatalf("%s should fail validation", tc.name)
		}
	}
	for _, behavior := range []string{"click", "slide", "rotate"} {
		cfg := domain.DefaultTenantConfig()
		cfg.Auth.CaptchaBehaviorEnabled = true
		cfg.Auth.CaptchaBehaviorType = behavior
		if err := cfg.Validate(); err != nil {
			t.Fatalf("behavior %s should pass: %v", behavior, err)
		}
	}
	for _, difficulty := range []string{"low", "medium", "high"} {
		cfg := domain.DefaultTenantConfig()
		cfg.Auth.CaptchaImageDifficulty = difficulty
		if err := cfg.Validate(); err != nil {
			t.Fatalf("difficulty %s should pass: %v", difficulty, err)
		}
	}
	for _, ttl := range []int{60, 600} {
		cfg := domain.DefaultTenantConfig()
		cfg.Auth.CaptchaTTLSeconds = ttl
		if err := cfg.Validate(); err != nil {
			t.Fatalf("ttl %d should pass: %v", ttl, err)
		}
	}
}

func TestCaptchaConfigRoundTrip(t *testing.T) {
	c := domain.DefaultTenantConfig()
	c.Auth.CaptchaBehaviorEnabled = true
	c.Auth.CaptchaBehaviorType = "rotate"
	c.Auth.CaptchaTTLSeconds = 90
	auth, _, _, err := c.ToJSON()
	if err != nil {
		t.Fatal(err)
	}
	got, err := domain.ParseTenantConfig(auth, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if got.Auth.CaptchaBehaviorType != "rotate" || got.Auth.CaptchaTTLSeconds != 90 {
		t.Fatalf("round trip = %+v", got.Auth)
	}
}

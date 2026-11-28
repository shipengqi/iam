package domain_test

import (
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
)

func TestDefaultTenantConfig(t *testing.T) {
	c := domain.DefaultTenantConfig()
	if !c.Auth.SSOEnabled || c.Password.MinLength != 8 || c.Login.CaptchaAfter != 3 {
		t.Fatalf("defaults = %+v", c)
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
	// 未指定的字段保持默认
	if !c.Password.RequireLower || !c.Password.RequireDigit || !c.Password.CheckLeaked {
		t.Fatalf("unspecified fields should keep defaults: %+v", c.Password)
	}
}

func TestParseTenantConfigLoginPolicy(t *testing.T) {
	c, err := domain.ParseTenantConfig("", "", `{"captcha_after":0,"max_failures":3,"lock_minutes":30}`)
	if err != nil {
		t.Fatal(err)
	}
	if c.Login.CaptchaAfter != 0 || c.Login.MaxFailures != 3 || c.Login.LockMinutes != 30 {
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
	c.Login.CaptchaAfter = 0
	a, p, l, err := c.ToJSON()
	if err != nil {
		t.Fatal(err)
	}
	got, err := domain.ParseTenantConfig(a, p, l)
	if err != nil {
		t.Fatal(err)
	}
	if got.Auth.SSOEnabled || got.Password.MinLength != 12 || got.Login.CaptchaAfter != 0 {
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
	c.Login.CaptchaAfter = -1
	if err := c.Validate(); err == nil {
		t.Fatal("negative captcha_after should fail")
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

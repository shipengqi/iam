package domain_test

import (
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
)

// 凭据寿命是安全边界，默认值必须等于部署基线的产品契约：
// SDK 的提前刷新阈值、结果回取窗口都建立在 access = 15 分钟之上。
func TestTokenPolicyDefaults(t *testing.T) {
	c := domain.DefaultTenantConfig()
	if c.Auth.Token.AccessTTLSeconds != 900 || c.Auth.Token.RefreshTTLSeconds != 604800 {
		t.Fatalf("token defaults = %+v", c.Auth.Token)
	}
	if got := c.Auth.Token.AccessTTL(); got != 15*time.Minute {
		t.Fatalf("AccessTTL = %v", got)
	}
	if got := c.Auth.Token.RefreshTTL(); got != 7*24*time.Hour {
		t.Fatalf("RefreshTTL = %v", got)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("defaults should be valid: %v", err)
	}
}

// 旧租户 JSON 没有 token 键时必须整体回落默认值，不需要数据迁移。
func TestTokenPolicyBackfillsUnset(t *testing.T) {
	c, err := domain.ParseTenantConfig(`{"sso_enabled":false}`, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if c.Auth.Token.AccessTTLSeconds != 900 || c.Auth.Token.RefreshTTLSeconds != 604800 {
		t.Fatalf("missing token object should fall back to defaults: %+v", c.Auth.Token)
	}

	// 只配一半：未配的那一半单独回落，不能被零值带跑。
	c, err = domain.ParseTenantConfig(`{"token":{"access_ttl_seconds":600}}`, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if c.Auth.Token.AccessTTLSeconds != 600 {
		t.Fatalf("access ttl = %d, want 600", c.Auth.Token.AccessTTLSeconds)
	}
	if c.Auth.Token.RefreshTTLSeconds != 604800 {
		t.Fatalf("refresh ttl = %d, want default 604800", c.Auth.Token.RefreshTTLSeconds)
	}
}

// 零值与负数都是「未配置」的写法，写路径必须归一化后仍能通过校验。
func TestTokenPolicyNormalizesExplicitZero(t *testing.T) {
	c, err := domain.ParseTenantConfig(`{"token":{"access_ttl_seconds":0,"refresh_ttl_seconds":-1}}`, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if c.Auth.Token.AccessTTLSeconds != 900 || c.Auth.Token.RefreshTTLSeconds != 604800 {
		t.Fatalf("zero values should normalize: %+v", c.Auth.Token)
	}
}

func TestTokenPolicyAcceptsBoundaries(t *testing.T) {
	cases := []struct {
		name    string
		access  int
		refresh int
	}{
		{"最短组合", domain.MinAccessTTLSeconds, domain.MinRefreshTTLSeconds},
		{"access 上限配最小 refresh", domain.MaxAccessTTLSeconds, 2 * domain.MaxAccessTTLSeconds},
		{"refresh 上限", 900, domain.MaxRefreshTTLSeconds},
	}
	for _, tc := range cases {
		policy := domain.TokenPolicy{AccessTTLSeconds: tc.access, RefreshTTLSeconds: tc.refresh}
		if err := policy.Validate(); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
	}
}

func TestTokenPolicyRejectsUnsafeValues(t *testing.T) {
	cases := []struct {
		name    string
		access  int
		refresh int
		want    string
	}{
		// 下限不是随手拍的：access 再短，客户端的提前刷新窗口就没有余量。
		{"access 过短", 299, 604800, "access_ttl_seconds"},
		{"access 过长", 3601, 604800, "access_ttl_seconds"},
		{"refresh 过短", 300, 599, "refresh_ttl_seconds"},
		{"refresh 过长", 900, 2592001, "refresh_ttl_seconds"},
		// 关系约束：refresh 必须先于 access 失效才不会退化。
		{"refresh 不足两倍 access", 3600, 7000, "at least twice"},
	}
	for _, tc := range cases {
		policy := domain.TokenPolicy{AccessTTLSeconds: tc.access, RefreshTTLSeconds: tc.refresh}
		err := policy.Validate()
		if err == nil {
			t.Fatalf("%s: expected rejection", tc.name)
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: error = %v, want contains %q", tc.name, err, tc.want)
		}
	}
}

// 关系约束必须经 TenantConfig.Validate 生效，否则管理面 PUT 会放行。
func TestTenantConfigRejectsInconsistentTokenPolicy(t *testing.T) {
	c := domain.DefaultTenantConfig()
	c.Auth.Token = domain.TokenPolicy{AccessTTLSeconds: 3600, RefreshTTLSeconds: 7000}
	if err := c.Validate(); err == nil {
		t.Fatal("expected cross-field rejection through TenantConfig.Validate")
	}
}

func TestTokenPolicyJSONRoundTrip(t *testing.T) {
	c := domain.DefaultTenantConfig()
	c.Auth.Token = domain.TokenPolicy{AccessTTLSeconds: 1800, RefreshTTLSeconds: 172800}
	authJSON, _, _, err := c.ToJSON()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := domain.ParseTenantConfig(authJSON, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Auth.Token != c.Auth.Token {
		t.Fatalf("round trip = %+v, want %+v", parsed.Auth.Token, c.Auth.Token)
	}
}

// 撤销标记的保留期由 MaxTokenRefreshTTL 派生：两者一旦脱钩，
// 被作废的轮换链会在标记过期后复活。这里锁住派生关系本身。
func TestMaxTokenRefreshTTLMatchesMaxSeconds(t *testing.T) {
	want := time.Duration(domain.MaxRefreshTTLSeconds) * time.Second
	if domain.MaxTokenRefreshTTL != want {
		t.Fatalf("MaxTokenRefreshTTL = %v, want %v", domain.MaxTokenRefreshTTL, want)
	}
	if domain.MaxTokenRefreshTTL <= time.Duration(domain.DefaultRefreshTTLSeconds)*time.Second {
		t.Fatal("max refresh TTL must exceed the default, otherwise the bound is meaningless")
	}
}

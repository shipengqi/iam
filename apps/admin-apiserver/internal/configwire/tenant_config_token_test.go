package configwire

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// defaultPolicyBody 用领域默认值生成一份「全量策略 PUT」的最小合法请求体，
// 避免测试硬编码必填字段清单（新增必填字段时这里自动跟上）。
func defaultPolicyBody(t *testing.T) map[string]any {
	t.Helper()
	authJSON, passwordJSON, loginJSON, err := domain.DefaultTenantConfig().ToJSON()
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	raw := fmt.Sprintf(`{"auth":%s,"password":%s,"login":%s}`, authJSON, passwordJSON, loginJSON)
	if err := json.Unmarshal([]byte(raw), &body); err != nil {
		t.Fatal(err)
	}
	return body
}

func encodeBody(t *testing.T, body map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// 旧客户端不发送 token：请求仍然合法，寿命由 WithDefaults 回填安全基线。
// 这是「新增可选字段」不破坏现有接入方的契约保证。
func TestDecodeTenantConfigWithoutTokenKeepsDefaults(t *testing.T) {
	cfg, err := DecodeTenantConfig(encodeBody(t, defaultPolicyBody(t)))
	if err != nil {
		t.Fatalf("omitting token must stay valid: %v", err)
	}
	cfg = cfg.WithDefaults()
	if cfg.Auth.Token.AccessTTLSeconds != domain.DefaultAccessTTLSeconds {
		t.Fatalf("access ttl = %d, want default", cfg.Auth.Token.AccessTTLSeconds)
	}
	if cfg.Auth.Token.RefreshTTLSeconds != domain.DefaultRefreshTTLSeconds {
		t.Fatalf("refresh ttl = %d, want default", cfg.Auth.Token.RefreshTTLSeconds)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("backfilled defaults must validate: %v", err)
	}
}

func TestDecodeTenantConfigAcceptsTokenPolicy(t *testing.T) {
	body := defaultPolicyBody(t)
	auth := body["auth"].(map[string]any)
	auth["token"] = map[string]any{"access_ttl_seconds": 1800, "refresh_ttl_seconds": 259200}

	cfg, err := DecodeTenantConfig(encodeBody(t, body))
	if err != nil {
		t.Fatal(err)
	}
	cfg = cfg.WithDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid token policy rejected: %v", err)
	}
	if cfg.Auth.Token.AccessTTLSeconds != 1800 || cfg.Auth.Token.RefreshTTLSeconds != 259200 {
		t.Fatalf("token policy = %+v", cfg.Auth.Token)
	}
}

// 只配一半是合法写法：另一半由 WithDefaults 补齐，而不是被当成 0 拒绝。
func TestDecodeTenantConfigAcceptsPartialTokenPolicy(t *testing.T) {
	body := defaultPolicyBody(t)
	body["auth"].(map[string]any)["token"] = map[string]any{"access_ttl_seconds": 600}

	cfg, err := DecodeTenantConfig(encodeBody(t, body))
	if err != nil {
		t.Fatal(err)
	}
	cfg = cfg.WithDefaults()
	if cfg.Auth.Token.AccessTTLSeconds != 600 {
		t.Fatalf("access ttl = %d, want 600", cfg.Auth.Token.AccessTTLSeconds)
	}
	if cfg.Auth.Token.RefreshTTLSeconds != domain.DefaultRefreshTTLSeconds {
		t.Fatalf("refresh ttl = %d, want default", cfg.Auth.Token.RefreshTTLSeconds)
	}
}

// wire 层只认显式登记的键：拼错或塞入未声明字段必须被拒绝，
// 不能静默忽略——否则管理员会以为配置生效了。
func TestDecodeTenantConfigRejectsUnknownTokenField(t *testing.T) {
	body := defaultPolicyBody(t)
	body["auth"].(map[string]any)["token"] = map[string]any{"access_ttl": 600}
	_, err := DecodeTenantConfig(encodeBody(t, body))
	if err == nil {
		t.Fatal("unknown token field must be rejected")
	}
	// 错误形状统一由 response.Invalid 拥有：路径在 details.field 里，
	// 这样前端能直接定位到出错的键，而不是只看到一句「invalid request」。
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error type = %T, want *response.APIError", err)
	}
	details, ok := apiErr.Details.(map[string]string)
	if !ok || !strings.Contains(details["field"], "access_ttl") {
		t.Fatalf("error details = %+v, want field naming access_ttl", apiErr.Details)
	}
}

func TestDecodeTenantConfigRejectsNonIntegerTokenField(t *testing.T) {
	cases := map[string]any{
		"字符串":       "600",
		"小数":        600.5,
		"对象":        map[string]any{"value": 600},
		"token 非对象": 600,
	}
	for name, value := range cases {
		body := defaultPolicyBody(t)
		body["auth"].(map[string]any)["token"] = value
		if _, err := DecodeTenantConfig(encodeBody(t, body)); err == nil {
			t.Fatalf("%s: expected rejection", name)
		}
	}
}

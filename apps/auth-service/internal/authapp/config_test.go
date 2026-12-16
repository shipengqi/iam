package authapp

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
)

// testIDPKey 是 32 个 'x' 的标准 base64，形状与生产 IDP_ENCRYPTION_KEY 一致。
const testIDPKey = "eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHg="

// TestLoadConfigOwnsCredentialPolicy 用 typed Config 断言替代源码文本扫描：
// 生产装配只能从 Config 读取 audience，不能在别处私设降级策略。
func TestLoadConfigOwnsCredentialPolicy(t *testing.T) {
	t.Setenv("MFA_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("IDP_ENCRYPTION_KEY", testIDPKey)
	cfg, err := LoadConfig("test")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ResourceAudience != oidc.AdminAudience {
		t.Fatalf("resource audience = %q, want %q", cfg.ResourceAudience, oidc.AdminAudience)
	}
	t.Setenv("AUTH_RESOURCE_AUDIENCE", "custom-audience")
	cfg, err = LoadConfig("test")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ResourceAudience != "custom-audience" {
		t.Fatalf("configured resource audience = %q", cfg.ResourceAudience)
	}
}

func TestLoadConfigRejectsBadMFASecretBeforeInfrastructure(t *testing.T) {
	t.Setenv("MFA_ENCRYPTION_KEY", "not-base64")
	if _, err := LoadConfig("test"); err == nil || !strings.Contains(err.Error(), "MFA_ENCRYPTION_KEY") {
		t.Fatalf("expected MFA key validation error, got %v", err)
	}
}

// OIDC 私钥与 IdP 凭据都经 secret 包加密落库；生产缺密钥必须启动失败，
// 不允许退回明文（INFRA-01）。
func TestLoadConfigRejectsMissingEncryptionKeyOutsideDev(t *testing.T) {
	t.Setenv("MFA_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("IDP_ENCRYPTION_KEY", "")
	t.Setenv("APP_ENV", "prod")
	if _, err := LoadConfig("test"); err == nil || !strings.Contains(err.Error(), "IDP_ENCRYPTION_KEY") {
		t.Fatalf("expected IDP key validation error, got %v", err)
	}
	t.Setenv("APP_ENV", "dev")
	if _, err := LoadConfig("test"); err != nil {
		t.Fatalf("dev must allow plaintext config: %v", err)
	}
}

func TestLoadConfigRejectsBadRedisURL(t *testing.T) {
	t.Setenv("MFA_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("IDP_ENCRYPTION_KEY", testIDPKey)
	t.Setenv("REDIS_URL", "://bad")
	if _, err := LoadConfig("test"); err == nil || !strings.Contains(err.Error(), "REDIS_URL") {
		t.Fatalf("expected REDIS_URL validation error, got %v", err)
	}
}

func TestGRPCListenAddrSeparatesFromTarget(t *testing.T) {
	t.Setenv("AUTH_GRPC_LISTEN_ADDR", ":19090")
	t.Setenv("AUTH_GRPC_TARGET", "auth-svc:18090")
	t.Setenv("AUTH_GRPC_ADDR", "legacy:18090")
	if got := grpcListenAddr(); got != ":19090" {
		t.Fatalf("listen addr = %q, want new var", got)
	}
}

func TestGRPCListenAddrIgnoresLegacyVar(t *testing.T) {
	t.Setenv("AUTH_GRPC_LISTEN_ADDR", "")
	t.Setenv("AUTH_GRPC_ADDR", "legacy:18090")
	if got := grpcListenAddr(); got != ":18090" {
		t.Fatalf("legacy AUTH_GRPC_ADDR must be ignored, got %q", got)
	}
}

func TestRedisOptionsFromEnv(t *testing.T) {
	t.Setenv("REDIS_URL", "")
	t.Setenv("REDIS_ADDR", "127.0.0.1:6379")
	opts, err := redisOptionsFromEnv()
	if err != nil || opts.Addr != "127.0.0.1:6379" || opts.TLSConfig != nil {
		t.Fatalf("addr options = %+v, err=%v", opts, err)
	}

	t.Setenv("REDIS_URL", "rediss://user:pass@redis.example.com:6380/2")
	opts, err = redisOptionsFromEnv()
	if err != nil {
		t.Fatalf("parse rediss URL: %v", err)
	}
	if opts.Addr != "redis.example.com:6380" || opts.Username != "user" || opts.Password != "pass" || opts.DB != 2 {
		t.Fatalf("parsed options = %+v", opts)
	}
	if opts.TLSConfig == nil {
		t.Fatal("rediss:// must enable TLS")
	}

	t.Setenv("REDIS_URL", "://bad")
	if _, err := redisOptionsFromEnv(); err == nil {
		t.Fatal("invalid REDIS_URL must fail at startup")
	}
}

func TestLoadConfigRejectsPartialSAMLKeyPair(t *testing.T) {
	t.Setenv("MFA_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("IDP_ENCRYPTION_KEY", testIDPKey)
	t.Setenv("SAML_SP_CERT_FILE", "/etc/iam/saml.crt")
	t.Setenv("SAML_SP_KEY_FILE", "")
	if _, err := LoadConfig("test"); err == nil || !strings.Contains(err.Error(), "SAML_SP_CERT_FILE") {
		t.Fatalf("expected partial SAML config error, got %v", err)
	}
	t.Setenv("SAML_SP_CERT_FILE", "")
	t.Setenv("SAML_SP_KEY_FILE", "/etc/iam/saml.key")
	if _, err := LoadConfig("test"); err == nil || !strings.Contains(err.Error(), "SAML_SP_KEY_FILE") {
		t.Fatalf("expected partial SAML config error, got %v", err)
	}
}

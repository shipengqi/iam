package authapp

import (
	"encoding/base64"
	"os"
	"strings"
	"testing"
)

// TestOIDCProductionUsesRedisCredential 是 §6.1「生产装配 Memory」的删除测试：
// 一旦把 code/refresh 改回 NewMemoryCodeStore/NewMemoryRefreshStore，本用例失败。
func TestOIDCProductionUsesRedisCredential(t *testing.T) {
	buf, err := os.ReadFile("build.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(buf)
	for _, banned := range []string{"NewMemoryCodeStore", "NewMemoryRefreshStore"} {
		if strings.Contains(src, banned) {
			t.Fatalf("production must not assemble %s", banned)
		}
	}
	for _, required := range []string{
		"onetime.New(onetime.NewRedisBackend(rdb)",
		"oidc.NewCodeStore(one)",
		"oidc.NewVersionedKeyManager(cfg.Issuer, credentialStates)",
		"sso.NewVersionedStore(sso.NewRedisStore(rdb), credentialStates)",
		"oidc.NewVersionedRefreshStore(one, credRevocation, revocations, credentialStates)",
	} {
		if !strings.Contains(src, required) {
			t.Fatalf("production assembly missing %q", required)
		}
	}
}

func TestLoadConfigRejectsBadMFASecretBeforeInfrastructure(t *testing.T) {
	t.Setenv("MFA_ENCRYPTION_KEY", "not-base64")
	if _, err := LoadConfig("test"); err == nil || !strings.Contains(err.Error(), "MFA_ENCRYPTION_KEY") {
		t.Fatalf("expected MFA key validation error, got %v", err)
	}
}

func TestLoadConfigRejectsBadRedisURL(t *testing.T) {
	t.Setenv("MFA_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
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

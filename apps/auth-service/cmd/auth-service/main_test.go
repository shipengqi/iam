package main

import (
	"os"
	"strings"
	"testing"
)

// TestOIDCProductionUsesRedisCredential 是 §6.1「生产装配 Memory」的删除测试：
// 一旦把 code/refresh 改回 NewMemoryCodeStore/NewMemoryRefreshStore，本用例失败。
func TestOIDCProductionUsesRedisCredential(t *testing.T) {
	buf, err := os.ReadFile("main.go")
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
		"oidc.NewVersionedKeyManager(issuer, credentialStates)",
		"sso.NewVersionedStore(sso.NewRedisStore(rdb), credentialStates)",
		"oidc.NewVersionedRefreshStore(one, credRevocation, revocations, credentialStates)",
	} {
		if !strings.Contains(src, required) {
			t.Fatalf("production assembly missing %q", required)
		}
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

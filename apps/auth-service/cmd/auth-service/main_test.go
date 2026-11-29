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
		"oidc.NewRefreshStore(one, credRevocation, revocations)",
	} {
		if !strings.Contains(src, required) {
			t.Fatalf("production assembly missing %q", required)
		}
	}
}

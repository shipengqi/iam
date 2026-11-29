package main

import (
	"os"
	"strings"
	"testing"
)

// TestMainWiresMFAChallengeRedisStore 是源码级装配断言：
// 防止生产 main.go 漏注入 challenge store 或把 Redis 退回内存 adapter。
func TestMainWiresMFAChallengeRedisStore(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	text := string(src)
	for _, fragment := range []string{
		"mfachallenge.NewRedisStore(rdb)",
		"authUC.SetChallengeStore(challengeStore)",
		"authRouter.SetMFAChallengeLogin(challengeStore, sessionStore, admission)",
	} {
		if !strings.Contains(text, fragment) {
			t.Fatalf("main.go missing wiring: %s", fragment)
		}
	}
	if strings.Contains(text, "mfachallenge.NewMemoryStore(") {
		t.Fatal("production main.go must not fall back to memory challenge store")
	}
	// 顺序保证：先构造 Redis store，再注入两个消费者。
	construct := strings.Index(text, "mfachallenge.NewRedisStore(rdb)")
	injectUC := strings.Index(text, "authUC.SetChallengeStore(")
	injectRouter := strings.Index(text, "authRouter.SetMFAChallengeLogin(")
	if construct < 0 || injectUC < construct || injectRouter < injectUC {
		t.Fatalf("wiring order wrong: construct=%d injectUC=%d injectRouter=%d", construct, injectUC, injectRouter)
	}
}

package main

import (
	"os"
	"regexp"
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
		"authRouter.SetMFAChallengeLogin(challengeStore, sessionIss)",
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

// TestMainWiresSingleSessionIssuer 防止任何一个登录入口绕过 sessionissue。
//
// 断言的是「实参是谁」而不是「出现过某个片段」：
// 把构造函数换成 sessionissue.New(tenantadmission.NewStubAdmission(), …) 也会让
// 五个入口全部失去准入约束，旧的片段计数断言抓不到这种改法。
func TestMainWiresSingleSessionIssuer(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	text := string(src)

	if !regexp.MustCompile(`sessionissue\.New\(\s*admission\s*,\s*sessionStore\s*\)`).MatchString(text) {
		t.Fatal("main.go 必须用 sessionissue.New(admission, sessionStore) 构造签发器")
	}
	for _, forbidden := range []string{
		"sessionissue.NewStub(",
		"tenantadmission.NewStubAdmission(",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("生产 main.go 不得使用测试替身: %s", forbidden)
		}
	}

	// 四个消费方必须拿到同一个实例变量。
	for _, pattern := range []string{
		`authRouter\.SetMFAChallengeLogin\(\s*challengeStore\s*,\s*sessionIss\s*\)`,
		`oidcRouter\.SetSSO\(\s*sessionStore\s*,\s*configReader\s*,\s*sessionIss\s*\)`,
		`handler\.NewWebAuthnRouter\(\s*manager\s*,\s*sessionStore\s*,\s*sessionIss\s*\)`,
		`sessionIss\s*,\s*issuer\s*,\s*samlProvider\s*\)`,
	} {
		if !regexp.MustCompile(pattern).MatchString(text) {
			t.Fatalf("main.go missing session issuer wiring: %s", pattern)
		}
	}
}

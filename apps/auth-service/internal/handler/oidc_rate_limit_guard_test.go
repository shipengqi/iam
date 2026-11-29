package handler_test

import (
	"os"
	"strings"
	"testing"
)

// TestOIDCRoutesAreRateLimited 守源码级装配：authorize 与 ssoLogin 都承载认证，
// 必须挂 login 限流中间件（与 token/introspect 的装配方式一致）。
// 用源码断言而非 Redis 集成，避免单测依赖外部基础设施。
func TestOIDCRoutesAreRateLimited(t *testing.T) {
	src, err := os.ReadFile("oidc_handler.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, want := range []string{
		`r.engine.GET("/oauth2/authorize", loginLimit, r.authorize)`,
		`r.engine.POST("/api/v1/sso/login", loginLimit, r.ssoLogin)`,
		`loginLimit = r.limiter.Middleware("login")`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("rate-limit guard missing: %q", want)
		}
	}
}

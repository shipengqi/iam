package handler_test

import (
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
)

// TestRouterConstructorsRequireLimiter 把「限流是构造必需依赖」固化为行为断言：
// 传 nil 必须在构造期失败，而不是注册一个之后无法修正的 no-op handler。
func TestRouterConstructorsRequireLimiter(t *testing.T) {
	t.Run("auth router", func(t *testing.T) {
		defer func() {
			if recover() == nil {
				t.Fatal("NewRouter must panic when limiter is nil")
			}
		}()
		_ = testsupport.AuthRouter(nil, nil)
	})
	t.Run("oidc router", func(t *testing.T) {
		defer func() {
			if recover() == nil {
				t.Fatal("NewOIDCRouter must panic when limiter is nil")
			}
		}()
		_ = handler.NewOIDCRouter(nil, oidc.NewKeyManager("iss", oidc.NewTestGate(nil, nil, nil, "")), nil, nil,
			"iss", tenantadmission.NewStubAdmission(), nil)
	})
}

// TestRoutersAcceptInjectedLimiter 证明生产构造顺序可接受真实依赖注入；
// 实际中间件生效由 TestRouterLimiterRegisteredBeforeRoutes / TestOIDCRouterLimiterRegisteredBeforeRoutes
// 在真实 Redis 下验证。
func TestRoutersAcceptInjectedLimiter(t *testing.T) {
	limiter := ratelimit.NewNoop()
	if router := testsupport.AuthRouter(nil, limiter); router == nil {
		t.Fatal("auth router not constructed")
	}
	if router := handler.NewOIDCRouter(nil, oidc.NewKeyManager("iss", oidc.NewTestGate(nil, nil, nil, "")), nil, nil,
		"iss", tenantadmission.NewStubAdmission(), limiter); router == nil {
		t.Fatal("oidc router not constructed")
	}
}

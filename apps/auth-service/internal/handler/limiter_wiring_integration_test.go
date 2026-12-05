package handler_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/redis/go-redis/v9"
)

var limiterIdentitySeq atomic.Uint64

func redisClientForLimiter(t *testing.T) (*redis.Client, string) {
	t.Helper()
	addr := os.Getenv("TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("TEST_REDIS_ADDR not set")
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr, DialTimeout: 2 * time.Second})
	if err := rdb.Ping(context.Background()).Err(); err != nil {
		t.Fatalf("redis unavailable: %v", err)
	}
	// gin.ClientIP 只接受合法 IP 形式的 X-Forwarded-For；用测试网段 IP 作为 identity，
	// 并在用例开始前清掉同 key，保证重复运行不会带入上次计数。
	seq := limiterIdentitySeq.Add(1)
	identity := fmt.Sprintf("203.0.113.%d", seq%253+1)
	_ = rdb.Del(context.Background(),
		"iam:ratelimit:login:"+identity, "iam:ratelimit:token:"+identity,
		"iam:ratelimit:captcha:"+identity).Err()
	return rdb, identity
}

func limitedRequest(app http.Handler, method, path, identity, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("X-Tenant-ID", "t-bootstrap")
	req.Header.Set("X-Forwarded-For", identity)
	// httptest 的默认 RemoteAddr 会让不同用例共享同一 ClientIP；显式设置远端地址，
	// 保证限流 key 与 cleanup 使用的 identity 一致。
	req.RemoteAddr = identity + ":40000"
	app.ServeHTTP(w, req)
	return w
}

// TestRouterLimiterRegisteredBeforeRoutes 用真实 Redis 验证生产构造顺序：
// 限流器必须在 routes() 之前进入 Router，已注册的 login 路由不再是 no-op。
func TestRouterLimiterRegisteredBeforeRoutes(t *testing.T) {
	rdb, identity := redisClientForLimiter(t)
	defer rdb.Close()
	t.Cleanup(func() {
		_ = rdb.Del(context.Background(), "iam:ratelimit:login:"+identity).Err()
	})

	limiter := ratelimit.New(rdb, map[string]ratelimit.Policy{
		"login": {Limit: 2, Window: time.Minute},
	})
	router := testsupport.AuthRouter(nil, limiter)

	for i := 0; i < 2; i++ {
		w := limitedRequest(router, http.MethodPost, "/api/v1/auth/login", identity, "not-json")
		if w.Code == http.StatusTooManyRequests {
			t.Fatalf("request %d was limited too early: %s", i+1, w.Body.String())
		}
	}
	w := limitedRequest(router, http.MethodPost, "/api/v1/auth/login", identity, "not-json")
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("third login should be 429, got %d: %s", w.Code, w.Body.String())
	}
}

// TestOIDCRouterLimiterRegisteredBeforeRoutes 覆盖 token 端点的生产构造顺序。
// 使用不支持的 grant_type，使请求在限流后由参数校验返回，不需要完整 OIDC flow。
func TestOIDCRouterLimiterRegisteredBeforeRoutes(t *testing.T) {
	rdb, identity := redisClientForLimiter(t)
	defer rdb.Close()
	t.Cleanup(func() {
		_ = rdb.Del(context.Background(), "iam:ratelimit:token:"+identity).Err()
	})

	limiter := ratelimit.New(rdb, map[string]ratelimit.Policy{
		"token": {Limit: 2, Window: time.Minute},
	})
	router := testsupport.OIDCRouter(testsupport.OIDCRouterOptions{
		Keys: oidc.NewKeyManager("iss", oidc.NewTestGate(nil, nil, nil, "")),
		Issuer: "iss", Limiter: limiter,
	})

	for i := 0; i < 2; i++ {
		w := limitedRequest(router, http.MethodPost, "/oauth2/token", identity, "grant_type=unsupported")
		if w.Code == http.StatusTooManyRequests {
			t.Fatalf("request %d was limited too early: %s", i+1, w.Body.String())
		}
	}
	w := limitedRequest(router, http.MethodPost, "/oauth2/token", identity, "grant_type=unsupported")
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("third token request should be 429, got %d: %s", w.Code, w.Body.String())
	}
}

// TestRateLimitSharedAcrossInstances 证明两个 auth 副本使用同一 Redis 时计数合并，
// 不各自放行两次（B07）。
func TestRateLimitSharedAcrossInstances(t *testing.T) {
	rdb, identity := redisClientForLimiter(t)
	defer rdb.Close()
	t.Cleanup(func() {
		_ = rdb.Del(context.Background(), "iam:ratelimit:login:"+identity).Err()
	})

	policy := map[string]ratelimit.Policy{"login": {Limit: 2, Window: time.Minute}}
	routerA := testsupport.AuthRouter(nil, ratelimit.New(rdb, policy))
	routerB := testsupport.AuthRouter(nil, ratelimit.New(rdb, policy))

	if w := limitedRequest(routerA, http.MethodPost, "/api/v1/auth/login", identity, "not-json"); w.Code == http.StatusTooManyRequests {
		t.Fatalf("first request should pass: %s", w.Body.String())
	}
	if w := limitedRequest(routerB, http.MethodPost, "/api/v1/auth/login", identity, "not-json"); w.Code == http.StatusTooManyRequests {
		t.Fatalf("second instance should see shared count: %s", w.Body.String())
	}
	if w := limitedRequest(routerA, http.MethodPost, "/api/v1/auth/login", identity, "not-json"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("third request across instances should be 429, got %d: %s", w.Code, w.Body.String())
	}
}

// TestCaptchaRouterLimiterRegisteredBeforeRoutes 证明合并后的挑战端点同时有
// 租户准入与限流：贵的 PNG/点选挑战签发必须受 captcha 窗口约束。
func TestCaptchaRouterLimiterRegisteredBeforeRoutes(t *testing.T) {
	rdb, identity := redisClientForLimiter(t)
	defer rdb.Close()
	t.Cleanup(func() {
		_ = rdb.Del(context.Background(), "iam:ratelimit:captcha:"+identity).Err()
	})

	limiter := ratelimit.New(rdb, map[string]ratelimit.Policy{
		"captcha": {Limit: 2, Window: time.Minute},
	})
	router := handler.NewCaptchaRouter(captcha.NewGate(captcha.NewMemoryStore()),
		tenantadmission.NewStubAdmission(), limiter)

	for i := 0; i < 2; i++ {
		w := limitedRequest(router, http.MethodGet, "/api/v1/captcha", identity, "")
		if w.Code == http.StatusTooManyRequests {
			t.Fatalf("request %d was limited too early: %s", i+1, w.Body.String())
		}
	}
	w := limitedRequest(router, http.MethodGet, "/api/v1/captcha", identity, "")
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("third captcha request should be 429, got %d: %s", w.Code, w.Body.String())
	}
}

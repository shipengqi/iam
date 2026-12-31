package ratelimit_test

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/alicebob/miniredis"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/redis/go-redis/v9"
)

func testRedis(t *testing.T) *redis.Client {
	t.Helper()
	addr := os.Getenv("TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("TEST_REDIS_ADDR not set")
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Fatalf("redis ping: %v", err)
	}
	t.Cleanup(func() { _ = rdb.Close() })
	return rdb
}

// TestAllowFixedWindow 验证固定窗口计数：前 N 次允许，第 N+1 次拒绝。
func TestAllowFixedWindow(t *testing.T) {
	rdb := testRedis(t)
	limiter := ratelimit.New(rdb, map[string]ratelimit.Policy{
		"login": {Limit: 2, Window: time.Minute},
	})
	identity := fmt.Sprintf("test_%d", time.Now().UnixNano())
	ctx := context.Background()

	for i := 1; i <= 2; i++ {
		ok, err := limiter.Allow(ctx, "login", identity)
		if err != nil || !ok {
			t.Fatalf("request %d = %v / %v, want allowed", i, ok, err)
		}
	}
	ok, err := limiter.Allow(ctx, "login", identity)
	if err != nil || ok {
		t.Fatalf("request 3 = %v / %v, want denied", ok, err)
	}
	// 清理测试 key。
	_ = rdb.Del(ctx, "iam:ratelimit:login:"+identity).Err()
}

// TestAllowWindowDoesNotExtendOnEveryRequest 守护固定窗口语义：持续请求不得续期 TTL。
func TestAllowWindowDoesNotExtendOnEveryRequest(t *testing.T) {
	srv, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	rdb := redis.NewClient(&redis.Options{Addr: srv.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	limiter := ratelimit.New(rdb, map[string]ratelimit.Policy{
		"login": {Limit: 100, Window: time.Minute},
	})
	ctx := context.Background()
	for i := 0; i < 10; i++ {
		if ok, err := limiter.Allow(ctx, "login", "ttl-check"); err != nil || !ok {
			t.Fatalf("request %d = %v / %v", i, ok, err)
		}
	}
	key := "iam:ratelimit:login:ttl-check"
	if got := srv.TTL(key); got <= 0 || got > time.Minute {
		t.Fatalf("TTL after 10 requests = %v, want (0,1m]", got)
	}
	srv.FastForward(2 * time.Minute)
	if ok, err := limiter.Allow(ctx, "login", "ttl-check"); err != nil || !ok {
		t.Fatalf("request after window expiry = %v / %v", ok, err)
	}
	if got, err := srv.Get(key); err != nil || got != "1" {
		t.Fatalf("counter after window expiry = %q / %v, want 1", got, err)
	}
}

// TestAllowUnknownScopeFailsClosed rejects misspelled or missing scopes.
func TestAllowUnknownScopeFailsClosed(t *testing.T) {
	limiter := ratelimit.New(nil, map[string]ratelimit.Policy{})
	ok, err := limiter.Allow(context.Background(), "unknown", "x")
	if err == nil || ok {
		t.Fatalf("unknown scope = %v / %v, want denied + error", ok, err)
	}
}

// TestAllowRedisFailureFailsClosed Redis 故障时限流拒绝（敏感端点不放行洪峰）。
func TestAllowRedisFailureFailsClosed(t *testing.T) {
	rdb := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", DialTimeout: 100 * time.Millisecond})
	defer rdb.Close()
	limiter := ratelimit.New(rdb, map[string]ratelimit.Policy{
		"login": {Limit: 10, Window: time.Minute},
	})
	ok, err := limiter.Allow(context.Background(), "login", "x")
	if err == nil || ok {
		t.Fatalf("redis failure = %v / %v, want denied + error", ok, err)
	}
}

// TestRecoveryScopesAreConfigured 守护模块内两级限流与路由 IP 限流的 scope 契约。
func TestRecoveryScopesAreConfigured(t *testing.T) {
	for scope, want := range map[string]ratelimit.Policy{
		"recovery_ip":         {Limit: 5, Window: 15 * time.Minute},
		"recovery_identifier": {Limit: 3, Window: 15 * time.Minute},
		"recovery_tenant":     {Limit: 60, Window: 15 * time.Minute},
	} {
		got, ok := ratelimit.DefaultPolicies[scope]
		if !ok || got != want {
			t.Fatalf("scope %s = %+v (ok=%v), want %+v", scope, got, ok, want)
		}
	}
}

func TestAllowExplicitlyDisabledPolicy(t *testing.T) {
	limiter := ratelimit.New(nil, map[string]ratelimit.Policy{"login": {Limit: 0}})
	if ok, err := limiter.Allow(context.Background(), "login", "u"); err != nil || !ok {
		t.Fatalf("explicit disable = %v / %v", ok, err)
	}
	var missing *ratelimit.Limiter
	if ok, err := missing.Allow(context.Background(), ratelimit.ScopeMFAStepUp, "u"); err == nil || ok {
		t.Fatalf("missing limiter = %v / %v", ok, err)
	}
}

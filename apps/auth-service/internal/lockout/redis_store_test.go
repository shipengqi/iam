package lockout_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/redis/go-redis/v9"
)

// 真实 Redis 集成测试：本机未设 TEST_REDIS_ADDR 时跳过；默认测试由
// contract_test.go 的 miniredis 用例覆盖真实 Lua 脚本。
func redisClient(t *testing.T) *redis.Client {
	t.Helper()
	addr := os.Getenv("TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("TEST_REDIS_ADDR not set")
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	if err := rdb.Ping(context.Background()).Err(); err != nil {
		t.Skipf("redis unavailable: %v", err)
	}
	return rdb
}

func TestRedisBackendWithService(t *testing.T) {
	rdb := redisClient(t)
	defer rdb.Close()
	backend := lockout.NewRedisBackend(rdb)
	svc := newService(backend)
	ctx := context.Background()
	key := "test_lockout_service"
	if err := svc.Clear(ctx, key); err != nil {
		t.Fatal(err)
	}
	defer svc.Clear(ctx, key)

	for i := 1; i <= 5; i++ {
		failures, until, err := svc.RecordFailure(ctx, key, lockout.DefaultPolicy())
		if err != nil || failures != i {
			t.Fatalf("failure %d = %d / %v", i, failures, err)
		}
		if (until != nil) != (i == 5) {
			t.Fatalf("failure %d lock = %v", i, until)
		}
	}
	st, err := svc.Check(ctx, key)
	if err != nil || !st.Locked {
		t.Fatalf("check after lock = %+v / %v", st, err)
	}
	if err := svc.Clear(ctx, key); err != nil {
		t.Fatal(err)
	}
	st, err = svc.Check(ctx, key)
	if err != nil || st.Locked || st.Failures != 0 {
		t.Fatalf("after clear = %+v / %v", st, err)
	}
}

func TestRedisBackendExpiredLock(t *testing.T) {
	rdb := redisClient(t)
	defer rdb.Close()
	backend := lockout.NewRedisBackend(rdb)
	svc := newService(backend)
	ctx := context.Background()
	key := "test_lockout_expired"
	if err := svc.Clear(ctx, key); err != nil {
		t.Fatal(err)
	}
	defer svc.Clear(ctx, key)

	for i := 0; i < 5; i++ {
		if _, _, err := svc.RecordFailure(ctx, key, lockout.DefaultPolicy()); err != nil {
			t.Fatal(err)
		}
	}
	st, _, err := backend.Load(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	st.LockedUntil = time.Now().UTC().Add(-time.Minute)
	if ok, err := backend.CompareAndSwap(ctx, key, st.Token, st, time.Now().UTC().Add(time.Hour)); err != nil || !ok {
		t.Fatalf("expire lock: ok=%v err=%v", ok, err)
	}
	got, err := svc.Check(ctx, key)
	if err != nil || got.Locked || got.Failures != 0 {
		t.Fatalf("expired lock = %+v / %v, want zero", got, err)
	}
}

func TestRedisBackendConcurrentClearAndRecord(t *testing.T) {
	rdb := redisClient(t)
	defer rdb.Close()
	backend := lockout.NewRedisBackend(rdb)
	svc := newService(backend)
	ctx := context.Background()
	key := "test_lockout_race"
	if err := svc.Clear(ctx, key); err != nil {
		t.Fatal(err)
	}
	defer svc.Clear(ctx, key)

	const rounds = 40
	done := make(chan error, rounds*2)
	for i := 0; i < rounds; i++ {
		go func() {
			_, _, err := svc.RecordFailure(ctx, key, lockout.DefaultPolicy())
			done <- err
		}()
		go func() { done <- svc.Clear(ctx, key) }()
	}
	for i := 0; i < rounds*2; i++ {
		if err := <-done; err != nil {
			// 高并发 Clear/Record 竞争可能耗尽 CAS 重试；fail-closed 返回 503
			// 是契约的一部分，不是数据损坏。只允许这一种错误。
			var api *response.APIError
			if !errors.As(err, &api) || api.Code != response.CodeStateUnavailable {
				t.Fatalf("concurrent op failed unexpectedly: %v", err)
			}
		}
	}
	st, err := svc.Check(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if st.Locked && st.Failures < lockout.DefaultPolicy().MaxFailures {
		t.Fatalf("contradictory state: failures=%d with active lock", st.Failures)
	}
}

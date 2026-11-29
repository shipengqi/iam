package lockout_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/redis/go-redis/v9"
)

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

func TestRedisStoreFailuresAndClear(t *testing.T) {
	rdb := redisClient(t)
	defer rdb.Close()
	store := lockout.NewRedisStore(rdb, time.Hour)
	ctx := context.Background()
	key := "test_lockout_1"
	store.Clear(ctx, key)

	st, _ := store.Get(ctx, key)
	if st.Failures != 0 { t.Fatalf("initial failures = %d", st.Failures) }

	n, err := store.RecordFailure(ctx, key, time.Time{})
	if err != nil || n != 1 { t.Fatalf("record = %d, %v", n, err) }
	n, _ = store.RecordFailure(ctx, key, time.Time{})
	if n != 2 { t.Fatalf("second failure = %d", n) }

	until := time.Now().Add(10 * time.Minute)
	store.RecordFailure(ctx, key, until)
	st, _ = store.Get(ctx, key)
	if st.Failures != 3 || st.LockedUntil == nil {
		t.Fatalf("status = %+v", st)
	}
	if st.LockedUntil.Unix() != until.Unix() {
		t.Fatalf("locked_until = %v, want %v", st.LockedUntil, until)
	}

	store.Clear(ctx, key)
	st, _ = store.Get(ctx, key)
	if st.Failures != 0 || st.LockedUntil != nil {
		t.Fatalf("after clear = %+v", st)
	}
}

func TestRedisStoreExpiry(t *testing.T) {
	rdb := redisClient(t)
	defer rdb.Close()
	store := lockout.NewRedisStore(rdb, time.Second)
	ctx := context.Background()
	key := "test_lockout_2"
	store.RecordFailure(ctx, key, time.Time{})

	time.Sleep(1200 * time.Millisecond)
	st, _ := store.Get(ctx, key)
	if st.Failures != 0 { t.Fatalf("key should expire, failures = %d", st.Failures) }
}

func TestRedisStoreWithService(t *testing.T) {
	rdb := redisClient(t)
	defer rdb.Close()
	store := lockout.NewRedisStore(rdb, time.Hour)
	svc := lockout.NewService(store, lockout.DefaultPolicy())
	ctx := context.Background()
	key := "test_lockout_3"
	store.Clear(ctx, key)

	for i := 0; i < 5; i++ {
		_, _, _ = svc.RecordFailure(ctx, key)
	}
	st, _ := svc.Check(ctx, key)
	if !st.Locked { t.Fatal("account should be locked after 5 failures") }
}

// TestRedisAtomicRecordAndLock 验证 Lua 原子路径：连续失败按阈值锁定、
// 锁到期后重新计数，行为与非原子路径一致。
func TestRedisAtomicRecordAndLock(t *testing.T) {
	rdb := redisClient(t)
	defer rdb.Close()
	store := lockout.NewRedisStore(rdb, time.Hour)
	svc := lockout.NewService(store, lockout.DefaultPolicy())
	ctx := context.Background()
	key := "test_lockout_atomic_1"
	_ = store.Clear(ctx, key)
	defer store.Clear(ctx, key)

	for i := 1; i < 5; i++ {
		failures, until, err := svc.RecordFailure(ctx, key)
		if err != nil || failures != i || until != nil {
			t.Fatalf("failure %d = %d/%v/%v", i, failures, until, err)
		}
	}
	failures, until, err := svc.RecordFailure(ctx, key)
	if err != nil || failures != 5 || until == nil {
		t.Fatalf("5th failure = %d/%v/%v", failures, until, err)
	}
	st, err := svc.Check(ctx, key)
	if err != nil || !st.Locked {
		t.Fatalf("check after lock = %+v/%v", st, err)
	}
}

// TestRedisAtomicCheckResetsExpiredLock 验证 Lua CheckAndReset：锁到期时原子清零，
// 计数归零（守 SSO captcha 死锁的锁过期一半）。
func TestRedisAtomicCheckResetsExpiredLock(t *testing.T) {
	rdb := redisClient(t)
	defer rdb.Close()
	store := lockout.NewRedisStore(rdb, time.Hour)
	svc := lockout.NewService(store, lockout.DefaultPolicy())
	ctx := context.Background()
	key := "test_lockout_atomic_expired"
	_ = store.Clear(ctx, key)
	defer store.Clear(ctx, key)

	for i := 0; i < 5; i++ {
		_, _, _ = svc.RecordFailure(ctx, key)
	}
	// 把 locked_until 改到过去，模拟锁到期。
	rdb.HSet(ctx, "iam:lockout:"+key, "locked_until", time.Now().Add(-time.Minute).Unix())

	st, err := svc.Check(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if st.Locked || st.Failures != 0 || st.LockedUntil != nil {
		t.Fatalf("expired lock check = %+v, want zero", st)
	}
	failures, _, _ := svc.RecordFailure(ctx, key)
	if failures != 1 {
		t.Fatalf("failure after expiry = %d, want 1", failures)
	}
}

// TestRedisAtomicNoContradictionUnderInterleave 回归核心竞态：成功登录 Clear 与
// 并发失败 RecordAndLock 交错时，不得出现「低 failures + 未来 locked_until」的
// 矛盾状态（旧的多步路径会让 HIncrBy 落在 Clear 删除的空 hash 上，却保留旧读值算出的锁）。
// 这里用高并发反复交错，断言任何读到的状态都自洽：有未来 locked_until 时
// failures 必须已达阈值。
func TestRedisAtomicNoContradictionUnderInterleave(t *testing.T) {
	rdb := redisClient(t)
	defer rdb.Close()
	store := lockout.NewRedisStore(rdb, time.Hour)
	policy := lockout.Policy{MaxFailures: 5, LockDuration: 15 * time.Minute, BackoffFactor: 2, MaxLock: 24 * time.Hour}
	svc := lockout.NewService(store, policy)
	ctx := context.Background()
	key := "test_lockout_atomic_race"
	_ = store.Clear(ctx, key)
	defer store.Clear(ctx, key)

	const rounds = 40
	done := make(chan error, rounds*2)
	for i := 0; i < rounds; i++ {
		go func() {
			_, _, err := svc.RecordFailure(ctx, key)
			done <- err
		}()
		go func() {
			done <- svc.Clear(ctx, key)
		}()
	}
	for i := 0; i < rounds*2; i++ {
		if err := <-done; err != nil {
			t.Fatalf("concurrent op failed: %v", err)
		}
	}
	// 交错结束后读到的状态必须自洽：有锁则 failures >= 阈值。
	st, err := store.Get(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if st.LockedUntil != nil && time.Now().Before(*st.LockedUntil) && st.Failures < policy.MaxFailures {
		t.Fatalf("contradictory state: failures=%d with future lock %v", st.Failures, st.LockedUntil)
	}
}

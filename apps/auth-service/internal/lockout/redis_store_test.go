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

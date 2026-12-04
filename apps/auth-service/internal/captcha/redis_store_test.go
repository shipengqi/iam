package captcha_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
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

func TestRedisStoreVerify(t *testing.T) {
	rdb := redisClient(t)
	defer rdb.Close()
	store := captcha.NewRedisStore(rdb)
	ctx := context.Background()

	id := "test_captcha_redis_1"
	store.Save(ctx, id, "Ab3D", time.Minute)
	ok, err := store.Verify(ctx, id, "ab3d")
	if err != nil || !ok {
		t.Fatalf("verify = %v, %v", ok, err)
	}
	// GETDEL 一次性
	ok, _ = store.Verify(ctx, id, "Ab3D")
	if ok {
		t.Fatal("captcha should be single-use")
	}
}

func TestRedisStoreExpiry(t *testing.T) {
	rdb := redisClient(t)
	defer rdb.Close()
	store := captcha.NewRedisStore(rdb)
	ctx := context.Background()

	id := "test_captcha_redis_2"
	store.Save(ctx, id, "ABCD", 100*time.Millisecond)
	time.Sleep(200 * time.Millisecond)
	ok, _ := store.Verify(ctx, id, "ABCD")
	if ok {
		t.Fatal("expired captcha should fail")
	}
}

func TestRedisStoreWrongAnswerConsumes(t *testing.T) {
	rdb := redisClient(t)
	defer rdb.Close()
	store := captcha.NewRedisStore(rdb)
	ctx := context.Background()

	id := "test_captcha_redis_3"
	store.Save(ctx, id, "ABCD", time.Minute)
	ok, _ := store.Verify(ctx, id, "WRONG")
	if ok {
		t.Fatal("wrong answer should fail")
	}
	ok, _ = store.Verify(ctx, id, "ABCD")
	if ok {
		t.Fatal("wrong attempt should still consume captcha")
	}
}

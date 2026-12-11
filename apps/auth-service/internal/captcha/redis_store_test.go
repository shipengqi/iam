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

func TestRedisStoreTakeOnce(t *testing.T) {
	rdb := redisClient(t)
	defer rdb.Close()
	store := captcha.NewRedisStore(rdb)
	ctx := context.Background()

	id := "test_captcha_redis_1"
	scope := captcha.Scope{TenantID: "t_test", Kind: captcha.KindImage}
	if err := store.Save(ctx, id, scope, "Ab3D", time.Minute); err != nil {
		t.Fatal(err)
	}
	got, answer, err := store.Take(ctx, id)
	if err != nil || got != scope || answer != "Ab3D" {
		t.Fatalf("take = %+v/%q/%v", got, answer, err)
	}
	if got, _, _ = store.Take(ctx, id); got != (captcha.Scope{}) {
		t.Fatal("captcha should be single-use")
	}
}

func TestRedisStoreExpiry(t *testing.T) {
	rdb := redisClient(t)
	defer rdb.Close()
	store := captcha.NewRedisStore(rdb)
	ctx := context.Background()

	id := "test_captcha_redis_2"
	if err := store.Save(ctx, id, captcha.Scope{Kind: captcha.KindImage}, "ABCD", 100*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if got, _, _ := store.Take(ctx, id); got != (captcha.Scope{}) {
		t.Fatal("expired captcha should fail")
	}
}

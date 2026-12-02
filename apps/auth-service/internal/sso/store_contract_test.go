package sso_test

import (
	"context"
	"os"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso/contracttest"
	"github.com/redis/go-redis/v9"
)

// 两个 adapter 跑同一组 Store 契约用例，不再各自维护 lifecycle 测试。
func TestMemoryStoreContract(t *testing.T) {
	contracttest.RunStoreContract(t, func(t *testing.T) sso.Store {
		return sso.NewMemoryStore()
	})
}

func TestRedisStoreContract(t *testing.T) {
	contracttest.RunStoreContract(t, func(t *testing.T) sso.Store {
		return sso.NewRedisStore(redisClient(t))
	})
}

func redisClient(t *testing.T) *redis.Client {
	t.Helper()
	addr := os.Getenv("TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("TEST_REDIS_ADDR not set")
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = rdb.Close() })
	if err := rdb.Ping(context.Background()).Err(); err != nil {
		t.Skipf("redis unavailable: %v", err)
	}
	return rdb
}

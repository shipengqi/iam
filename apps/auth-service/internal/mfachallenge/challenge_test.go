package mfachallenge

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/redis/go-redis/v9"
)

// TestMemoryStoreContract 进程内 adapter 跑完整领域契约（跨实例 C-04 按设计跳过）。
func TestMemoryStoreContract(t *testing.T) {
	RunChallengeContract(t,
		func(t *testing.T) Store { return NewMemoryStore() },
		WithExpiringStoreFactory(func(t *testing.T) Store {
			return newWithTTL(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts), time.Millisecond)
		}),
	)
}

// TestRedisStoreContract 生产 adapter 跑同一组契约；未配置 TEST_REDIS_ADDR 时跳过。
func TestRedisStoreContract(t *testing.T) {
	addr := os.Getenv("TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("TEST_REDIS_ADDR not set")
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	defer rdb.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Skipf("redis unavailable at %s: %v", addr, err)
	}
	RunChallengeContract(t,
		func(t *testing.T) Store { return NewRedisStore(rdb) },
		WithCrossInstanceFactory(func(t *testing.T) (Store, Store) {
			return NewRedisStore(rdb), NewRedisStore(rdb)
		}),
		WithExpiringStoreFactory(func(t *testing.T) Store {
			return newWithTTL(onetime.New(onetime.NewRedisBackend(rdb), onetime.DefaultMaxAttempts), time.Millisecond)
		}),
	)
}

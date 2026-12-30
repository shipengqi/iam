package sso_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	"github.com/redis/go-redis/v9"
)

type redisVersionChecker struct{ current int64 }

func (c redisVersionChecker) Check(_ context.Context, _, _ string, version int64) error {
	if version != c.current {
		return credentialstate.ErrInvalid
	}
	return nil
}

func uniquePruneTenant(t *testing.T) string {
	return "prune_" + strings.ReplaceAll(t.Name(), "/", "_") + "_" + fmt.Sprint(time.Now().UnixNano())
}

// TestRedisStorePruneStaleSessionsDeletesOldGeneration 用 miniredis 守护真实键与
// 索引的清理语义；真实 Redis 复验见 TestRedisStorePruneStaleSessionsRealRedis。
func TestRedisStorePruneStaleSessionsDeletesOldGeneration(t *testing.T) {
	store, rdb := newRedisStore(t)
	runRedisPruneScenario(t, store, rdb, uniquePruneTenant(t))
}

// TestRedisStorePruneStaleSessionsRealRedis 在 TEST_REDIS_ADDR 指向真实 Redis 时
// 复验同一语义（未配置时跳过）。
func TestRedisStorePruneStaleSessionsRealRedis(t *testing.T) {
	rdb := redisClient(t)
	runRedisPruneScenario(t, sso.NewRedisStore(rdb), rdb, uniquePruneTenant(t))
}

func runRedisPruneScenario(t *testing.T, store *sso.RedisStore, rdb *redis.Client, tenant string) {
	t.Helper()
	user := "u1"
	ctx := context.Background()
	t.Cleanup(func() { _ = store.DeleteUserSessions(context.Background(), tenant, user) })

	versioned := sso.NewVersionedStore(store, redisVersionChecker{current: 2})
	oldSess, err := store.Create(domain.WithCredentialVersion(ctx, 1), tenant, user, 24*time.Hour)
	if err != nil {
		t.Fatalf("Create old: %v", err)
	}
	currentSess, err := store.Create(domain.WithCredentialVersion(ctx, 2), tenant, user, time.Hour)
	if err != nil {
		t.Fatalf("Create current: %v", err)
	}

	// 展示列表会隐藏旧代际会话，这正是清理不能复用 ListByUser 的原因。
	listed, err := versioned.ListByUser(ctx, tenant, user)
	if err != nil || len(listed) != 1 || listed[0].Handle != currentSess.Handle {
		t.Fatalf("display list = %+v / %v, want only current generation", listed, err)
	}

	deleted, err := versioned.PruneStaleSessions(ctx, tenant, user, 2)
	if err != nil || deleted != 1 {
		t.Fatalf("PruneStaleSessions = (%d, %v), want (1, nil)", deleted, err)
	}
	// 旧代际的会话键、句柄映射与索引成员都必须从 Redis 真正删除。
	if n, err := rdb.Exists(ctx, "iam:sso:"+tenant+":"+oldSess.TokenDigest).Result(); err != nil || n != 0 {
		t.Fatalf("stale session key exists = %d / %v, want 0", n, err)
	}
	if n, err := rdb.Exists(ctx, "iam:sso-handle:"+tenant+":"+oldSess.Handle).Result(); err != nil || n != 0 {
		t.Fatalf("stale handle key exists = %d / %v, want 0", n, err)
	}
	if n, err := rdb.ZCard(ctx, "iam:sso-user:"+tenant+":"+user).Result(); err != nil || n != 1 {
		t.Fatalf("user index size = %d / %v, want 1", n, err)
	}
	if _, err := versioned.Get(ctx, tenant, oldSess.ID); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("stale session still readable: %v", err)
	}
	if _, err := versioned.GetByHandle(ctx, tenant, currentSess.Handle); err != nil {
		t.Fatalf("current generation session removed: %v", err)
	}
	if deleted, err := versioned.PruneStaleSessions(ctx, tenant, user, 2); err != nil || deleted != 0 {
		t.Fatalf("second PruneStaleSessions = (%d, %v), want (0, nil)", deleted, err)
	}
}

// R06 回归：旧代际会话若滞留索引，会占用 MaxSessions 配额并按到期时刻淘汰掉
// 新代际会话（旧会话 TTL 更长时，被淘汰的反而是新会话）。清理后配额只统计活会话。
func TestRedisStorePruneStaleSessionsFreesMaxSessionsQuota(t *testing.T) {
	store, rdb := newRedisStore(t)
	runRedisMaxSessionsPruneScenario(t, store, rdb, uniquePruneTenant(t))
}

func TestRedisStorePruneStaleSessionsFreesMaxSessionsQuotaRealRedis(t *testing.T) {
	rdb := redisClient(t)
	runRedisMaxSessionsPruneScenario(t, sso.NewRedisStore(rdb), rdb, uniquePruneTenant(t))
}

func runRedisMaxSessionsPruneScenario(t *testing.T, store *sso.RedisStore, rdb *redis.Client, tenant string) {
	t.Helper()
	user := "u1"
	ctx := sso.WithPolicy(context.Background(), sso.Policy{MaxSessions: 2})
	t.Cleanup(func() { _ = store.DeleteUserSessions(context.Background(), tenant, user) })

	oldSess, err := store.Create(domain.WithCredentialVersion(ctx, 1), tenant, user, 24*time.Hour)
	if err != nil {
		t.Fatalf("Create old: %v", err)
	}
	// 新代际会话 TTL 更短：若旧会话仍占配额，MaxSessions=2 时下一个登录会按到期
	// 时刻淘汰这个新会话，而不是已失效的旧会话。
	kept, err := store.Create(domain.WithCredentialVersion(ctx, 2), tenant, user, time.Hour)
	if err != nil {
		t.Fatalf("Create kept: %v", err)
	}

	versioned := sso.NewVersionedStore(store, redisVersionChecker{current: 2})
	deleted, err := versioned.PruneStaleSessions(ctx, tenant, user, 2)
	if err != nil || deleted != 1 {
		t.Fatalf("PruneStaleSessions = (%d, %v), want (1, nil)", deleted, err)
	}
	if n, err := rdb.ZCard(ctx, "iam:sso-user:"+tenant+":"+user).Result(); err != nil || n != 1 {
		t.Fatalf("user index size after prune = %d / %v, want 1", n, err)
	}

	fresh, err := store.Create(domain.WithCredentialVersion(ctx, 2), tenant, user, time.Hour)
	if err != nil {
		t.Fatalf("Create fresh: %v", err)
	}
	if _, err := store.Get(ctx, tenant, kept.ID); err != nil {
		t.Fatalf("live session evicted after stale cleanup: %v", err)
	}
	if _, err := store.Get(ctx, tenant, fresh.ID); err != nil {
		t.Fatalf("fresh session unreadable: %v", err)
	}
	if _, err := store.Get(ctx, tenant, oldSess.ID); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("stale session still readable: %v", err)
	}
	list, err := versioned.ListByUser(ctx, tenant, user)
	if err != nil || len(list) != 2 {
		t.Fatalf("live sessions = %+v / %v, want 2", list, err)
	}
}

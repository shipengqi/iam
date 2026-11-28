package sso_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/redis/go-redis/v9"
)

func TestMemorySessionLifecycle(t *testing.T) {
	store := sso.NewMemoryStore()
	ctx := context.Background()

	sess, err := store.Create(ctx, "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(ctx, "t_1", sess.ID)
	if err != nil || got.UserID != "u1" {
		t.Fatalf("get = %+v, %v", got, err)
	}

	// 错误租户不能读
	if _, err := store.Get(ctx, "t_2", sess.ID); err != sso.ErrNoSession {
		t.Fatalf("cross tenant session should fail: %v", err)
	}

	store.Delete(ctx, "t_1", sess.ID)
	if _, err := store.Get(ctx, "t_1", sess.ID); err != sso.ErrNoSession {
		t.Fatalf("deleted session should fail: %v", err)
	}
}

func TestMemoryDeleteUserSessions(t *testing.T) {
	store := sso.NewMemoryStore()
	ctx := context.Background()
	s1, _ := store.Create(ctx, "t_1", "u1", time.Hour)
	s2, _ := store.Create(ctx, "t_1", "u1", time.Hour)
	s3, _ := store.Create(ctx, "t_1", "u2", time.Hour)

	store.DeleteUserSessions(ctx, "t_1", "u1")
	if _, err := store.Get(ctx, "t_1", s1.ID); err != sso.ErrNoSession {
		t.Fatal("session 1 should be deleted")
	}
	if _, err := store.Get(ctx, "t_1", s2.ID); err != sso.ErrNoSession {
		t.Fatal("session 2 should be deleted")
	}
	if _, err := store.Get(ctx, "t_1", s3.ID); err != nil {
		t.Fatal("other user's session should survive")
	}
}

func TestMemorySessionExpiry(t *testing.T) {
	store := sso.NewMemoryStore()
	ctx := context.Background()
	sess, _ := store.Create(ctx, "t_1", "u1", 100*time.Millisecond)
	time.Sleep(200 * time.Millisecond)
	if _, err := store.Get(ctx, "t_1", sess.ID); err != sso.ErrNoSession {
		t.Fatal("expired session should fail")
	}
}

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

func TestRedisSessionLifecycle(t *testing.T) {
	rdb := redisClient(t)
	defer rdb.Close()
	store := sso.NewRedisStore(rdb)
	ctx := context.Background()
	tenantID := "t_sso_test"

	sess, err := store.Create(ctx, tenantID, "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(ctx, tenantID, sess.ID)
	if err != nil || got.UserID != "u1" {
		t.Fatalf("get = %+v, %v", got, err)
	}

	// 滑动续期后仍可读
	store.Touch(ctx, tenantID, sess.ID, 2*time.Hour)
	if _, err := store.Get(ctx, tenantID, sess.ID); err != nil {
		t.Fatal(err)
	}

	// 批量撤销
	store.DeleteUserSessions(ctx, tenantID, "u1")
	if _, err := store.Get(ctx, tenantID, sess.ID); err != sso.ErrNoSession {
		t.Fatalf("session should be revoked: %v", err)
	}
}

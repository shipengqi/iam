package sso_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/redis/go-redis/v9"
)

// AUTH-05 回归：Redis 快照等价于什么，完全取决于库里存了什么。
// 这里直接扫全库断言会话口令既不出现在任何键里，也不出现在任何值里——
// 只检查某个前缀的键名会漏掉「口令被写进别的结构」的回归。
func TestRedisStoreNeverPersistsSessionToken(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("miniredis: %v", err)
	}
	t.Cleanup(mr.Close)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	store := sso.NewRedisStore(rdb)
	ctx := context.Background()
	sess, err := store.Create(ctx, "t1", "u1", time.Hour)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if sess.ID == "" || sess.Handle == "" || sess.ID == sess.Handle {
		t.Fatalf("handle and token must be distinct non-empty values: %+v", sess)
	}

	assertNoPlaintext(t, rdb, sess.ID)

	// 用户索引与设备列表只认公开句柄。
	members, err := rdb.ZRange(ctx, "iam:sso-user:t1:u1", 0, -1).Result()
	if err != nil {
		t.Fatalf("read user index: %v", err)
	}
	if len(members) != 1 || members[0] != sess.Handle {
		t.Fatalf("user index = %v, want only the public handle", members)
	}

	// 句柄能定位会话，但拿不到口令；口令也不能反过来当句柄用。
	byHandle, err := store.GetByHandle(ctx, "t1", sess.Handle)
	if err != nil {
		t.Fatalf("GetByHandle: %v", err)
	}
	if byHandle.ID != "" {
		t.Fatalf("handle lookup leaked the session token: %q", byHandle.ID)
	}
	if _, err := store.GetByHandle(ctx, "t1", sess.ID); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("token accepted as handle: %v", err)
	}

	// 滑动续期只延长 TTL，不改变「库里没有口令」这一事实。
	if err := store.Touch(ctx, "t1", sess.ID, time.Hour); err != nil {
		t.Fatalf("Touch: %v", err)
	}
	assertNoPlaintext(t, rdb, sess.ID)
	if _, err := store.GetByHandle(ctx, "t1", sess.Handle); err != nil {
		t.Fatalf("handle lookup after Touch: %v", err)
	}
}

// 删除必须同时清掉会话键、句柄映射与用户索引，否则索引会残留可枚举的僵尸项。
func TestRedisStoreDeleteByHandleClearsEveryKey(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("miniredis: %v", err)
	}
	t.Cleanup(mr.Close)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	store := sso.NewRedisStore(rdb)
	ctx := context.Background()
	sess, err := store.Create(ctx, "t1", "u1", time.Hour)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := store.DeleteByHandle(ctx, "t1", sess.Handle); err != nil {
		t.Fatalf("DeleteByHandle: %v", err)
	}
	if _, err := store.Get(ctx, "t1", sess.ID); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("session survived handle deletion: %v", err)
	}
	if keys, err := rdb.Keys(ctx, "iam:sso*").Result(); err != nil || len(keys) != 0 {
		t.Fatalf("leftover keys = %v / %v", keys, err)
	}
	// 幂等：重复删除不报错。
	if err := store.DeleteByHandle(ctx, "t1", sess.Handle); err != nil {
		t.Fatalf("second DeleteByHandle: %v", err)
	}
}

// assertNoPlaintext 扫描全部键、字符串值与集合成员，任何一处出现口令都失败。
func assertNoPlaintext(t *testing.T, rdb *redis.Client, token string) {
	t.Helper()
	ctx := context.Background()
	keys, err := rdb.Keys(ctx, "*").Result()
	if err != nil {
		t.Fatalf("scan keys: %v", err)
	}
	if len(keys) == 0 {
		t.Fatal("expected at least one key after Create")
	}
	for _, key := range keys {
		if strings.Contains(key, token) {
			t.Fatalf("redis key leaks session token: %s", key)
		}
		switch rdb.Type(ctx, key).Val() {
		case "string":
			value, err := rdb.Get(ctx, key).Result()
			if err != nil {
				t.Fatalf("read %s: %v", key, err)
			}
			if strings.Contains(value, token) {
				t.Fatalf("redis value of %s leaks session token: %s", key, value)
			}
		case "set":
			members, err := rdb.SMembers(ctx, key).Result()
			if err != nil {
				t.Fatalf("read set %s: %v", key, err)
			}
			for _, member := range members {
				if strings.Contains(member, token) {
					t.Fatalf("redis set %s leaks session token: %s", key, member)
				}
			}
		case "zset":
			members, err := rdb.ZRange(ctx, key, 0, -1).Result()
			if err != nil {
				t.Fatalf("read zset %s: %v", key, err)
			}
			for _, member := range members {
				if strings.Contains(member, token) {
					t.Fatalf("redis zset %s leaks session token: %s", key, member)
				}
			}
		}
	}
}

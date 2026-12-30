package sso_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/redis/go-redis/v9"
)

// R07 回归：Touch 曾经先 GET 再无条件 SET；若会话在两步之间被删除，SET 会把
// 已删除的会话重新写回而句柄映射已经不存在。现在 Touch 用单个 Lua 脚本原子
// 核对旧载荷（CAS）与句柄映射，并在会话消失时返回 ErrNoSession、不复活任何键。
//
// hook 在 Touch 的写命令（旧实现的 SET 管线或新实现的 EVAL）真正执行前插入
// 一次并发删除/淘汰，构成可控交错；miniredis 单机无法用 goroutine 稳定复现该窗口。
func TestRedisStoreTouchDoesNotResurrectDeletedSession(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name   string
		remove func(t *testing.T, other *sso.RedisStore, tenant, user string, sess *sso.Session)
	}{
		{
			name: "Delete",
			remove: func(t *testing.T, other *sso.RedisStore, tenant, _ string, sess *sso.Session) {
				if err := other.Delete(context.Background(), tenant, sess.ID); err != nil {
					t.Errorf("concurrent Delete: %v", err)
				}
			},
		},
		{
			name: "DeleteByHandle",
			remove: func(t *testing.T, other *sso.RedisStore, tenant, _ string, sess *sso.Session) {
				if err := other.DeleteByHandle(context.Background(), tenant, sess.Handle); err != nil {
					t.Errorf("concurrent DeleteByHandle: %v", err)
				}
			},
		},
		{
			name: "DeleteUserSessions",
			remove: func(t *testing.T, other *sso.RedisStore, tenant, user string, _ *sso.Session) {
				if err := other.DeleteUserSessions(context.Background(), tenant, user); err != nil {
					t.Errorf("concurrent DeleteUserSessions: %v", err)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store, rdb, _, otherStore, _ := newTouchRaceFixture(t)
			tenant, user := "t1", "u1"
			sess, err := store.Create(ctx, tenant, user, time.Hour)
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			hook := &touchInterleaveHook{fire: func() {
				tc.remove(t, otherStore, tenant, user, sess)
			}}
			rdb.AddHook(hook)

			if err := store.Touch(ctx, tenant, sess.ID, time.Hour); !errors.Is(err, sso.ErrNoSession) {
				t.Fatalf("Touch after concurrent %s = %v, want ErrNoSession", tc.name, err)
			}
			assertSessionKeysAbsent(t, ctx, otherStore, tenant, sess)
			if list, err := store.ListByUser(ctx, tenant, user); err != nil || len(list) != 0 {
				t.Fatalf("list after concurrent %s = %+v / %v, want empty", tc.name, list, err)
			}
		})
	}
}

// 并发淘汰（MaxSessions 创建新会话）也必须让旧会话的 Touch 失败且不能把旧记录
// 写回；新会话本身保持可用，索引里只留下新会话。
func TestRedisStoreTouchDoesNotResurrectEvictedSession(t *testing.T) {
	ctx := context.Background()
	store, rdb, _, otherStore, _ := newTouchRaceFixture(t)
	tenant, user := "t1", "u1"
	sess, err := store.Create(ctx, tenant, user, time.Hour)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	var replacement *sso.Session
	hook := &touchInterleaveHook{fire: func() {
		created, err := otherStore.Create(sso.WithPolicy(context.Background(), sso.Policy{MaxSessions: 1}),
			tenant, user, time.Hour)
		if err != nil {
			t.Errorf("concurrent Create: %v", err)
			return
		}
		replacement = created
	}}
	rdb.AddHook(hook)

	if err := store.Touch(ctx, tenant, sess.ID, time.Hour); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("Touch evicted session = %v, want ErrNoSession", err)
	}
	assertSessionKeysAbsent(t, ctx, otherStore, tenant, sess)
	if replacement == nil {
		t.Fatal("concurrent replacement session was not created")
	}
	if _, err := store.Get(ctx, tenant, replacement.ID); err != nil {
		t.Fatalf("replacement session unreadable: %v", err)
	}
	list, err := store.ListByUser(ctx, tenant, user)
	if err != nil || len(list) != 1 || list[0].Handle != replacement.Handle {
		t.Fatalf("list after eviction race = %+v / %v, want only replacement", list, err)
	}
}

// 句柄映射缺失时（已删除或异常丢失）Touch 不能只续期会话而留下无法枚举/撤销的
// 孤儿记录；应返回 ErrNoSession 并清理孤儿会话键。
func TestRedisStoreTouchRejectsMissingHandleMapping(t *testing.T) {
	ctx := context.Background()
	store, rdb, rawOther, _, _ := newTouchRaceFixture(t)
	tenant, user := "t1", "u1"
	sess, err := store.Create(ctx, tenant, user, time.Hour)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := rawOther.Del(ctx, "iam:sso-handle:"+tenant+":"+sess.Handle).Err(); err != nil {
		t.Fatalf("drop handle mapping: %v", err)
	}

	if err := store.Touch(ctx, tenant, sess.ID, time.Hour); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("Touch without handle mapping = %v, want ErrNoSession", err)
	}
	if n, err := rdb.Exists(ctx, "iam:sso:"+tenant+":"+sess.TokenDigest).Result(); err != nil || n != 0 {
		t.Fatalf("orphan session key exists = %d / %v, want 0", n, err)
	}
}

// Touch 读到旧载荷后若另一并发 Touch 已改写会话，CAS 应重读重试并成功，
// 而不是用旧快照覆盖新状态。
func TestRedisStoreTouchRetriesOnConcurrentTouch(t *testing.T) {
	ctx := context.Background()
	store, rdb, _, otherStore, _ := newTouchRaceFixture(t)
	tenant, user := "t1", "u1"
	sess, err := store.Create(ctx, tenant, user, time.Hour)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	hook := &touchInterleaveHook{fire: func() {
		if err := otherStore.Touch(context.Background(), tenant, sess.ID, 2*time.Hour); err != nil {
			t.Errorf("concurrent Touch: %v", err)
		}
	}}
	rdb.AddHook(hook)

	if err := store.Touch(ctx, tenant, sess.ID, time.Hour); err != nil {
		t.Fatalf("Touch with concurrent CAS conflict: %v", err)
	}
	got, err := store.Get(ctx, tenant, sess.ID)
	if err != nil {
		t.Fatalf("Get after retried Touch: %v", err)
	}
	if got.Handle != sess.Handle {
		t.Fatalf("handle after retried Touch = %q, want %q", got.Handle, sess.Handle)
	}
}

// R07 回归：Create/Touch 曾经按当前会话 TTL 无条件设置用户索引 TTL。同用户存在
// 长 TTL 会话时，后续短 TTL 会话（创建或续期）会把索引提前过期，导致列表、批量
// 撤销与并发上限漏掉仍在存活的长会话。索引 TTL 必须覆盖所有存活会话且只延长不缩短。
func TestRedisStoreIndexTTLCoversLongestLiveSession(t *testing.T) {
	ctx := context.Background()
	indexKey := "iam:sso-user:t1:u1"

	t.Run("CreateShortAfterLongKeepsIndex", func(t *testing.T) {
		store, rdb, _, _, mr := newTouchRaceFixture(t)
		long, err := store.Create(ctx, "t1", "u1", 24*time.Hour)
		if err != nil {
			t.Fatalf("Create long: %v", err)
		}
		if _, err := store.Create(ctx, "t1", "u1", time.Hour); err != nil {
			t.Fatalf("Create short: %v", err)
		}
		pttl, err := rdb.PTTL(ctx, indexKey).Result()
		if err != nil {
			t.Fatalf("PTTL index: %v", err)
		}
		if pttl < 24*time.Hour {
			t.Fatalf("index TTL after short Create = %s, want >= 24h (long session still live)", pttl)
		}

		// 越过短会话 1h 及其索引旧 TTL 2h：长会话仍应能被枚举并批量撤销。
		mr.FastForward(3 * time.Hour)
		list, err := store.ListByUser(ctx, "t1", "u1")
		if err != nil || len(list) != 1 || list[0].Handle != long.Handle {
			t.Fatalf("list after short session expired = %+v / %v, want long session", list, err)
		}
		if err := store.DeleteUserSessions(ctx, "t1", "u1"); err != nil {
			t.Fatalf("DeleteUserSessions: %v", err)
		}
		if _, err := store.Get(ctx, "t1", long.ID); !errors.Is(err, sso.ErrNoSession) {
			t.Fatalf("long session survived batch revoke: %v", err)
		}
	})

	t.Run("TouchShortDoesNotShortenIndex", func(t *testing.T) {
		store, rdb, _, _, mr := newTouchRaceFixture(t)
		long, err := store.Create(ctx, "t1", "u1", 24*time.Hour)
		if err != nil {
			t.Fatalf("Create long: %v", err)
		}
		short, err := store.Create(ctx, "t1", "u1", time.Hour)
		if err != nil {
			t.Fatalf("Create short: %v", err)
		}
		if err := store.Touch(ctx, "t1", short.ID, time.Hour); err != nil {
			t.Fatalf("Touch short: %v", err)
		}
		pttl, err := rdb.PTTL(ctx, indexKey).Result()
		if err != nil {
			t.Fatalf("PTTL index: %v", err)
		}
		if pttl < 24*time.Hour {
			t.Fatalf("index TTL after short Touch = %s, want >= 24h (long session still live)", pttl)
		}

		mr.FastForward(3 * time.Hour)
		list, err := store.ListByUser(ctx, "t1", "u1")
		if err != nil || len(list) != 1 || list[0].Handle != long.Handle {
			t.Fatalf("list after short session expired = %+v / %v, want long session", list, err)
		}
	})

	t.Run("CreateLongAfterShortExtendsIndex", func(t *testing.T) {
		store, rdb, _, _, _ := newTouchRaceFixture(t)
		if _, err := store.Create(ctx, "t1", "u1", time.Hour); err != nil {
			t.Fatalf("Create short: %v", err)
		}
		if _, err := store.Create(ctx, "t1", "u1", 24*time.Hour); err != nil {
			t.Fatalf("Create long: %v", err)
		}
		pttl, err := rdb.PTTL(ctx, indexKey).Result()
		if err != nil {
			t.Fatalf("PTTL index: %v", err)
		}
		if pttl < 24*time.Hour {
			t.Fatalf("index TTL after long Create = %s, want >= 24h", pttl)
		}
	})
}

func newTouchRaceFixture(t *testing.T) (*sso.RedisStore, *redis.Client, *redis.Client, *sso.RedisStore, *miniredis.Miniredis) {
	t.Helper()
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("miniredis: %v", err)
	}
	t.Cleanup(mr.Close)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	otherClient := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = otherClient.Close() })
	// 返回 (被测 store, 被测 client, 独立观察 client, 独立 store)。观察/交错客户端
	// 不带 hook，避免 hook 递归触发自身。
	return sso.NewRedisStore(rdb), rdb, otherClient, sso.NewRedisStore(otherClient), mr
}

func assertSessionKeysAbsent(t *testing.T, ctx context.Context, other *sso.RedisStore, tenant string, sess *sso.Session) {
	t.Helper()
	if _, err := other.Get(ctx, tenant, sess.ID); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("session resurrected/readable after delete: %v", err)
	}
	if _, err := other.GetByHandle(ctx, tenant, sess.Handle); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("handle still resolves after delete: %v", err)
	}
}

// touchInterleaveHook 在第一次写命令（SET 管线或 EVAL 脚本）真正发送前执行一次 fire。
type touchInterleaveHook struct {
	once sync.Once
	fire func()
}

func (h *touchInterleaveHook) DialHook(next redis.DialHook) redis.DialHook { return next }

func (h *touchInterleaveHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		switch strings.ToLower(cmd.Name()) {
		case "set", "eval", "evalsha":
			h.once.Do(h.fire)
		}
		return next(ctx, cmd)
	}
}

func (h *touchInterleaveHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		for _, cmd := range cmds {
			if strings.ToLower(cmd.Name()) == "set" {
				h.once.Do(h.fire)
				break
			}
		}
		return next(ctx, cmds)
	}
}

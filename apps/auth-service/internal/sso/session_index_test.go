package sso_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/redis/go-redis/v9"
)

// AUTH-18 回归：用户索引曾经是 Set，只在 Create/Touch 时被续期、过期成员永不摘除，
// 于是每次登录都往同一个集合里加一个句柄，集合只增不减。
// 现在索引是 score=到期毫秒的 ZSET，写路径按 score 裁掉过期成员。
func TestRedisStoreUserIndexPrunesExpiredEntries(t *testing.T) {
	store, rdb := newRedisStore(t)
	ctx := context.Background()
	indexKey := "iam:sso-user:t1:u1"

	for i := 0; i < 3; i++ {
		if _, err := store.Create(ctx, "t1", "u1", 120*time.Millisecond); err != nil {
			t.Fatalf("Create %d: %v", i, err)
		}
	}
	if n, err := rdb.ZCard(ctx, indexKey).Result(); err != nil || n != 3 {
		t.Fatalf("index size after 3 live sessions = %d / %v, want 3", n, err)
	}

	time.Sleep(200 * time.Millisecond)
	// 过期会话在签发下一个会话时被裁掉，索引规模与「仍存活的会话」同步，
	// 而不是「历史上签发过的会话总数」。
	if _, err := store.Create(ctx, "t1", "u1", time.Hour); err != nil {
		t.Fatalf("Create after expiry: %v", err)
	}
	if n, err := rdb.ZCard(ctx, indexKey).Result(); err != nil || n != 1 {
		t.Fatalf("index size after expiry + new session = %d / %v, want 1", n, err)
	}
}

// AUTH-18 回归：并发上限曾经是「先 SMEMBERS 读全部会话，再在管道里删超额部分」，
// 并发登录会各自读到「还有空位」而一起越过 MaxSessions。
// 现在上限判定与写入在同一个脚本里，任何并发交错都只能留下 MaxSessions 个会话。
//
// 只在真实 Redis 上跑：miniredis 执行脚本期间会让出全局锁，EVAL 不是原子的，
// 用它断言并发不变式既会误报也证明不了什么。
func TestRedisStoreMaxSessionsEvictionIsAtomic(t *testing.T) {
	store := sso.NewRedisStore(redisClient(t))
	ctx := sso.WithPolicy(context.Background(), sso.Policy{MaxSessions: 1})
	tenant, user := t.Name(), "u1"

	const logins = 16
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		created []*sso.Session
	)
	for i := 0; i < logins; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sess, err := store.Create(ctx, tenant, user, time.Hour)
			if err != nil {
				t.Errorf("concurrent Create: %v", err)
				return
			}
			mu.Lock()
			created = append(created, sess)
			mu.Unlock()
		}()
	}
	wg.Wait()
	if t.Failed() {
		return
	}
	t.Cleanup(func() {
		_ = store.DeleteUserSessions(context.Background(), tenant, user)
	})

	list, err := store.ListByUser(ctx, tenant, user)
	if err != nil {
		t.Fatalf("ListByUser: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("live sessions = %d, want 1 (MaxSessions=1)", len(list))
	}
	// 淘汰掉的会话必须真的不可用，而不只是从索引里消失。
	survivors := 0
	for _, sess := range created {
		_, err := store.Get(ctx, tenant, sess.ID)
		if err == nil {
			survivors++
			continue
		}
		if !errors.Is(err, sso.ErrNoSession) {
			t.Fatalf("Get evicted session: %v", err)
		}
	}
	if survivors != 1 {
		t.Fatalf("readable sessions = %d, want 1", survivors)
	}
}

// 淘汰按「到期时刻」升序挑牺牲者，但刚签发的会话永不参与淘汰：
// 否则新会话 TTL 比旧会话短时，用户会拿到一个当场失效的 Cookie。
func TestRedisStoreMaxSessionsKeepsFreshSessionWithShorterTTL(t *testing.T) {
	store, _ := newRedisStore(t)
	ctx := sso.WithPolicy(context.Background(), sso.Policy{MaxSessions: 1})

	old, err := store.Create(ctx, "t1", "u1", 24*time.Hour)
	if err != nil {
		t.Fatalf("Create old: %v", err)
	}
	fresh, err := store.Create(ctx, "t1", "u1", time.Minute)
	if err != nil {
		t.Fatalf("Create fresh: %v", err)
	}

	if _, err := store.Get(ctx, "t1", fresh.ID); err != nil {
		t.Fatalf("fresh session unreadable: %v", err)
	}
	if _, err := store.Get(ctx, "t1", old.ID); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("superseded session readable: %v", err)
	}
	list, err := store.ListByUser(ctx, "t1", "u1")
	if err != nil || len(list) != 1 || list[0].Handle != fresh.Handle {
		t.Fatalf("list = %+v / %v, want only the fresh session", list, err)
	}
}

// Touch 必须把索引分数一起前移，否则续期后的会话会被 ZREMRANGEBYSCORE 当成过期裁掉，
// 单点登出就会漏掉仍在使用的会话。
func TestRedisStoreTouchAdvancesIndexScore(t *testing.T) {
	store, rdb := newRedisStore(t)
	ctx := context.Background()

	sess, err := store.Create(ctx, "t1", "u1", 2*time.Second)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := store.Touch(ctx, "t1", sess.ID, time.Hour); err != nil {
		t.Fatalf("Touch: %v", err)
	}
	score, err := rdb.ZScore(ctx, "iam:sso-user:t1:u1", sess.Handle).Result()
	if err != nil {
		t.Fatalf("ZScore: %v", err)
	}
	if got := time.UnixMilli(int64(score)); got.Before(time.Now().Add(30 * time.Minute)) {
		t.Fatalf("index score = %s, want it advanced by Touch", got)
	}
}

// 过期会话不能只从返回值里消失、却永远留在索引里：列表读取同时把它摘掉，
// 否则每次读到它都要白跑一次批量 GET，索引也永远等不到收敛。
func TestRedisStoreListByUserPrunesExpiredEntries(t *testing.T) {
	store, rdb := newRedisStore(t)
	ctx := context.Background()

	if _, err := store.Create(ctx, "t1", "u1", 120*time.Millisecond); err != nil {
		t.Fatalf("Create: %v", err)
	}
	time.Sleep(200 * time.Millisecond)

	list, err := store.ListByUser(ctx, "t1", "u1")
	if err != nil || len(list) != 0 {
		t.Fatalf("list = %+v / %v, want empty", list, err)
	}
	if n, err := rdb.ZCard(ctx, "iam:sso-user:t1:u1").Result(); err != nil || n != 0 {
		t.Fatalf("expired index entries = %d / %v, want 0", n, err)
	}
}

// 句柄映射有自己的 TTL（会话 TTL + 1h），比会话活得久；反过来若句柄映射先消失，
// 索引里就会留下一个永远读不出会话的僵尸成员。列表读取必须顺手摘掉它。
func TestRedisStoreListByUserDropsOrphanIndexEntries(t *testing.T) {
	store, rdb := newRedisStore(t)
	ctx := context.Background()

	sess, err := store.Create(ctx, "t1", "u1", time.Hour)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := rdb.Del(ctx, "iam:sso-handle:t1:"+sess.Handle).Err(); err != nil {
		t.Fatalf("drop handle mapping: %v", err)
	}

	list, err := store.ListByUser(ctx, "t1", "u1")
	if err != nil || len(list) != 0 {
		t.Fatalf("list = %+v / %v, want empty", list, err)
	}
	if n, err := rdb.ZCard(ctx, "iam:sso-user:t1:u1").Result(); err != nil || n != 0 {
		t.Fatalf("orphan index entries = %d / %v, want 0", n, err)
	}
}

// newRedisStore 用 miniredis 起一个进程内 Redis：本组用例守护键布局与脚本语义，
// 不依赖真实 Redis（真实环境复验见 docs/TODO.md）。
func newRedisStore(t *testing.T) (*sso.RedisStore, *redis.Client) {
	t.Helper()
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("miniredis: %v", err)
	}
	t.Cleanup(mr.Close)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	return sso.NewRedisStore(rdb), rdb
}

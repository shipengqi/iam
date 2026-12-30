// Package contracttest 承载 sso.Store 的共享契约用例。
//
// 单独拆成子包是为了不把 testing 编进任何引用 sso 的生产二进制：生产代码永不
// import 本包，只有 sso 的 _test.go 通过工厂调用 RunStoreContract。
package contracttest

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/domain"
)

var idSeq atomic.Uint64

// RunStoreContract 对任意 sso.Store adapter 跑同一组用例 S-01~S-08。
//
// factory 每次调用返回一个可用的独立 store。Redis 工厂在无 TEST_REDIS_ADDR
// 或连不上时于子测试内 t.Skip，因此无 Redis 环境不会失败。
//
// 契约边界（索引/TTL 属 adapter 能力，不进入跨 adapter 断言）：
//   - Create/Get/Touch/Delete/DeleteUserSessions 的可见语义必须一致；
//   - Touch 只续期已存在且未过期的登录会话，否则返回 sso.ErrNoSession；
//   - Delete/DeleteUserSessions 幂等，且只作用于 tenant+user 范围；
//   - Redis 维护独立的用户索引（TTL 覆盖该用户所有存活会话，只延长不缩短，
//     Touch 原子续期并核对句柄映射）；MemoryStore 无独立索引 TTL，
//     过期由 Get/Touch 按 ExpiresAt 判定。
//     两者都必须保证：会话存活期内（含 Touch 后）批量撤销能枚举到它。
func RunStoreContract(t *testing.T, factory func(t *testing.T) sso.Store) {
	t.Helper()
	if factory == nil {
		t.Fatal("RunStoreContract: nil factory")
	}

	t.Run("S01_CreateGetRoundTrip", func(t *testing.T) {
		store := factory(t)
		tenant, user := ids(t)
		ctx := context.Background()
		t.Cleanup(func() { _ = store.DeleteUserSessions(ctx, tenant, user) })

		sess, err := store.Create(ctx, tenant, user, time.Hour)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		if sess.ID == "" || sess.TenantID != tenant || sess.UserID != user {
			t.Fatalf("Create = %+v", sess)
		}
		got, err := store.Get(ctx, tenant, sess.ID)
		if err != nil || got.ID != sess.ID || got.UserID != user {
			t.Fatalf("Get = %+v, %v", got, err)
		}
	})

	t.Run("S02_TouchMissingSessionIsErrNoSession", func(t *testing.T) {
		store := factory(t)
		tenant, user := ids(t)
		ctx := context.Background()

		if err := store.Touch(ctx, tenant, "missing-session", time.Hour); !errors.Is(err, sso.ErrNoSession) {
			t.Fatalf("Touch missing = %v, want ErrNoSession", err)
		}

		sess, err := store.Create(ctx, tenant, user, time.Hour)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		t.Cleanup(func() { _ = store.DeleteUserSessions(ctx, tenant, user) })
		if err := store.Delete(ctx, tenant, sess.ID); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if err := store.Touch(ctx, tenant, sess.ID, time.Hour); !errors.Is(err, sso.ErrNoSession) {
			t.Fatalf("Touch deleted = %v, want ErrNoSession", err)
		}
	})

	t.Run("S03_TouchExtendsLifetime", func(t *testing.T) {
		store := factory(t)
		tenant, user := ids(t)
		ctx := context.Background()
		t.Cleanup(func() { _ = store.DeleteUserSessions(ctx, tenant, user) })

		sess, err := store.Create(ctx, tenant, user, 1200*time.Millisecond)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		if err := store.Touch(ctx, tenant, sess.ID, 30*time.Second); err != nil {
			t.Fatalf("Touch: %v", err)
		}
		time.Sleep(1600 * time.Millisecond)
		if _, err := store.Get(ctx, tenant, sess.ID); err != nil {
			t.Fatalf("Get after Touch = %v, want live session", err)
		}
	})

	t.Run("S04_TouchThenBatchRevokeUsesIndex", func(t *testing.T) {
		store := factory(t)
		tenant, user := ids(t)
		_, other := ids(t)
		ctx := context.Background()
		t.Cleanup(func() {
			_ = store.DeleteUserSessions(ctx, tenant, user)
			_ = store.DeleteUserSessions(ctx, tenant, other)
		})

		s1, err := store.Create(ctx, tenant, user, time.Hour)
		if err != nil {
			t.Fatalf("Create s1: %v", err)
		}
		s2, err := store.Create(ctx, tenant, user, time.Hour)
		if err != nil {
			t.Fatalf("Create s2: %v", err)
		}
		s3, err := store.Create(ctx, tenant, other, time.Hour)
		if err != nil {
			t.Fatalf("Create s3: %v", err)
		}
		// 滑动续期后用户索引仍须枚举到会话，否则批量撤销漏掉它（N05）。
		if err := store.Touch(ctx, tenant, s1.ID, time.Hour); err != nil {
			t.Fatalf("Touch: %v", err)
		}
		if err := store.DeleteUserSessions(ctx, tenant, user); err != nil {
			t.Fatalf("DeleteUserSessions: %v", err)
		}
		for _, id := range []string{s1.ID, s2.ID} {
			if _, err := store.Get(ctx, tenant, id); !errors.Is(err, sso.ErrNoSession) {
				t.Fatalf("session %s survived batch revoke: %v", id, err)
			}
		}
		if _, err := store.Get(ctx, tenant, s3.ID); err != nil {
			t.Fatalf("other user's session must survive: %v", err)
		}
	})

	t.Run("S05_DeleteRemovesFromUserIndex", func(t *testing.T) {
		store := factory(t)
		tenant, user := ids(t)
		ctx := context.Background()
		t.Cleanup(func() { _ = store.DeleteUserSessions(ctx, tenant, user) })

		s1, err := store.Create(ctx, tenant, user, time.Hour)
		if err != nil {
			t.Fatalf("Create s1: %v", err)
		}
		s2, err := store.Create(ctx, tenant, user, time.Hour)
		if err != nil {
			t.Fatalf("Create s2: %v", err)
		}
		if err := store.Delete(ctx, tenant, s1.ID); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if _, err := store.Get(ctx, tenant, s1.ID); !errors.Is(err, sso.ErrNoSession) {
			t.Fatalf("deleted session still readable: %v", err)
		}
		if err := store.DeleteUserSessions(ctx, tenant, user); err != nil {
			t.Fatalf("DeleteUserSessions: %v", err)
		}
		if _, err := store.Get(ctx, tenant, s2.ID); !errors.Is(err, sso.ErrNoSession) {
			t.Fatalf("sibling session survived batch revoke: %v", err)
		}
	})

	t.Run("S06_ExpiredSessionCannotBeGotOrTouched", func(t *testing.T) {
		store := factory(t)
		tenant, user := ids(t)
		ctx := context.Background()
		t.Cleanup(func() { _ = store.DeleteUserSessions(ctx, tenant, user) })

		sess, err := store.Create(ctx, tenant, user, 200*time.Millisecond)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		time.Sleep(350 * time.Millisecond)
		if _, err := store.Get(ctx, tenant, sess.ID); !errors.Is(err, sso.ErrNoSession) {
			t.Fatalf("Get expired = %v, want ErrNoSession", err)
		}
		// 过期会话不得被 Touch 复活。
		if err := store.Touch(ctx, tenant, sess.ID, time.Hour); !errors.Is(err, sso.ErrNoSession) {
			t.Fatalf("Touch expired = %v, want ErrNoSession", err)
		}
	})

	t.Run("S07_CrossTenantGetTouchAndRevoke", func(t *testing.T) {
		store := factory(t)
		tenant, user := ids(t)
		otherTenant, _ := ids(t)
		ctx := context.Background()
		t.Cleanup(func() { _ = store.DeleteUserSessions(ctx, tenant, user) })

		sess, err := store.Create(ctx, tenant, user, time.Hour)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		if _, err := store.Get(ctx, otherTenant, sess.ID); !errors.Is(err, sso.ErrNoSession) {
			t.Fatalf("cross-tenant Get = %v, want ErrNoSession", err)
		}
		if err := store.Touch(ctx, otherTenant, sess.ID, time.Hour); !errors.Is(err, sso.ErrNoSession) {
			t.Fatalf("cross-tenant Touch = %v, want ErrNoSession", err)
		}
		if err := store.DeleteUserSessions(ctx, otherTenant, user); err != nil {
			t.Fatalf("cross-tenant DeleteUserSessions: %v", err)
		}
		if _, err := store.Get(ctx, tenant, sess.ID); err != nil {
			t.Fatalf("own tenant session must survive: %v", err)
		}
	})

	t.Run("S09_ListByUserScopesAndSorts", func(t *testing.T) {
		store := factory(t)
		tenant, user := ids(t)
		_, other := ids(t)
		otherTenant, _ := ids(t)
		ctx := context.Background()
		t.Cleanup(func() {
			_ = store.DeleteUserSessions(ctx, tenant, user)
			_ = store.DeleteUserSessions(ctx, tenant, other)
			_ = store.DeleteUserSessions(ctx, otherTenant, user)
		})

		ctx = sso.WithDevice(ctx, sso.Device{IP: "203.0.113.9", UserAgent: "contract-agent"})
		s1, err := store.Create(ctx, tenant, user, time.Hour)
		if err != nil {
			t.Fatalf("Create s1: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
		ctx2 := sso.WithDevice(context.Background(), sso.Device{IP: "198.51.100.4", UserAgent: "other-agent"})
		s2, err := store.Create(ctx2, tenant, user, time.Hour)
		if err != nil {
			t.Fatalf("Create s2: %v", err)
		}
		if _, err := store.Create(ctx, tenant, other, time.Hour); err != nil {
			t.Fatalf("Create other user: %v", err)
		}
		if _, err := store.Create(ctx, otherTenant, user, time.Hour); err != nil {
			t.Fatalf("Create other tenant: %v", err)
		}
		if err := store.Delete(ctx, tenant, s1.ID); err != nil {
			t.Fatalf("Delete s1: %v", err)
		}

		list, err := store.ListByUser(ctx, tenant, user)
		if err != nil {
			t.Fatalf("ListByUser: %v", err)
		}
		if len(list) != 1 || list[0].Handle != s2.Handle {
			t.Fatalf("list = %+v, want only s2", list)
		}
		// 列表是展示面：即便调用方拿到整条记录，也绝不能带走会话口令。
		if list[0].ID != "" {
			t.Fatalf("ListByUser leaked session token: %q", list[0].ID)
		}
		if list[0].IP != "198.51.100.4" || list[0].UserAgent != "other-agent" {
			t.Fatalf("device facts = %+v", list[0])
		}
		if got, _ := store.ListByUser(ctx, otherTenant, user); len(got) != 1 || got[0].TenantID != otherTenant {
			t.Fatalf("cross-tenant list = %+v", got)
		}
		if got, _ := store.ListByUser(ctx, tenant, other); len(got) != 1 || got[0].UserID != other {
			t.Fatalf("other-user list = %+v", got)
		}
	})

	t.Run("S10_ListByUserExcludesExpired", func(t *testing.T) {
		store := factory(t)
		tenant, user := ids(t)
		ctx := context.Background()
		t.Cleanup(func() { _ = store.DeleteUserSessions(ctx, tenant, user) })

		if _, err := store.Create(ctx, tenant, user, 150*time.Millisecond); err != nil {
			t.Fatalf("Create: %v", err)
		}
		time.Sleep(250 * time.Millisecond)
		list, err := store.ListByUser(ctx, tenant, user)
		if err != nil || len(list) != 0 {
			t.Fatalf("expired list = %+v / %v", list, err)
		}
	})

	t.Run("S08_DeleteAndBatchRevokeAreIdempotent", func(t *testing.T) {
		store := factory(t)
		tenant, user := ids(t)
		ctx := context.Background()

		if err := store.Delete(ctx, tenant, "never-created"); err != nil {
			t.Fatalf("Delete missing: %v", err)
		}
		if err := store.DeleteUserSessions(ctx, tenant, user); err != nil {
			t.Fatalf("DeleteUserSessions missing: %v", err)
		}
		sess, err := store.Create(ctx, tenant, user, time.Hour)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		if err := store.DeleteUserSessions(ctx, tenant, user); err != nil {
			t.Fatalf("first batch revoke: %v", err)
		}
		if err := store.DeleteUserSessions(ctx, tenant, user); err != nil {
			t.Fatalf("second batch revoke: %v", err)
		}
		if _, err := store.Get(ctx, tenant, sess.ID); !errors.Is(err, sso.ErrNoSession) {
			t.Fatalf("revoked session readable: %v", err)
		}
	})

	t.Run("S11_MaxSessionsEvictsOldest", func(t *testing.T) {
		store := factory(t)
		tenant, user := ids(t)
		ctx := sso.WithPolicy(context.Background(), sso.Policy{MaxSessions: 2})
		t.Cleanup(func() { _ = store.DeleteUserSessions(ctx, tenant, user) })

		first, err := store.Create(ctx, tenant, user, time.Hour)
		if err != nil {
			t.Fatalf("Create 1: %v", err)
		}
		time.Sleep(2 * time.Millisecond)
		second, err := store.Create(ctx, tenant, user, time.Hour)
		if err != nil {
			t.Fatalf("Create 2: %v", err)
		}
		time.Sleep(2 * time.Millisecond)
		third, err := store.Create(ctx, tenant, user, time.Hour)
		if err != nil {
			t.Fatalf("Create 3: %v", err)
		}
		if _, err := store.Get(ctx, tenant, first.ID); !errors.Is(err, sso.ErrNoSession) {
			t.Fatalf("oldest session still readable: %v", err)
		}
		for _, keep := range []string{second.ID, third.ID} {
			if _, err := store.Get(ctx, tenant, keep); err != nil {
				t.Fatalf("surviving session %s unreadable: %v", keep, err)
			}
		}
	})

	t.Run("S12_IdleTimeoutExpiresSession", func(t *testing.T) {
		store := factory(t)
		tenant, user := ids(t)
		ctx := sso.WithPolicy(context.Background(), sso.Policy{IdleTimeout: 20 * time.Millisecond})
		t.Cleanup(func() { _ = store.DeleteUserSessions(ctx, tenant, user) })

		sess, err := store.Create(ctx, tenant, user, time.Hour)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		time.Sleep(30 * time.Millisecond)
		if _, err := store.Get(ctx, tenant, sess.ID); !errors.Is(err, sso.ErrNoSession) {
			t.Fatalf("idle-expired session still readable: %v", err)
		}
		if err := store.Touch(ctx, tenant, sess.ID, time.Hour); !errors.Is(err, sso.ErrNoSession) {
			t.Fatalf("idle-expired session revived by Touch: %v", err)
		}
	})

	t.Run("S13_AbsoluteTimeoutSurvivesTouch", func(t *testing.T) {
		store := factory(t)
		tenant, user := ids(t)
		ctx := sso.WithPolicy(context.Background(), sso.Policy{AbsoluteTimeout: 30 * time.Millisecond})
		t.Cleanup(func() { _ = store.DeleteUserSessions(ctx, tenant, user) })

		sess, err := store.Create(ctx, tenant, user, time.Hour)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
		if err := store.Touch(ctx, tenant, sess.ID, time.Hour); err != nil {
			t.Fatalf("Touch within absolute window: %v", err)
		}
		time.Sleep(25 * time.Millisecond)
		if _, err := store.Get(ctx, tenant, sess.ID); !errors.Is(err, sso.ErrNoSession) {
			t.Fatalf("absolute-expired session still readable after Touch: %v", err)
		}
	})

	// S14 守护 AUTH-05 的核心不变量：句柄是公开标识，口令是秘密，两者不可互换。
	t.Run("S14_HandleAndTokenAreNotInterchangeable", func(t *testing.T) {
		store := factory(t)
		tenant, user := ids(t)
		ctx := context.Background()
		t.Cleanup(func() { _ = store.DeleteUserSessions(ctx, tenant, user) })

		sess, err := store.Create(ctx, tenant, user, time.Hour)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		if sess.Handle == "" || sess.ID == "" || sess.Handle == sess.ID {
			t.Fatalf("handle/token must be distinct and non-empty: %+v", sess)
		}
		// 句柄能查会话，但拿不到口令。
		byHandle, err := store.GetByHandle(ctx, tenant, sess.Handle)
		if err != nil {
			t.Fatalf("GetByHandle: %v", err)
		}
		if byHandle.Handle != sess.Handle || byHandle.UserID != user {
			t.Fatalf("GetByHandle = %+v", byHandle)
		}
		if byHandle.ID != "" {
			t.Fatalf("GetByHandle leaked session token: %q", byHandle.ID)
		}
		// 口令不能当句柄用：撤销端点若接受 Cookie 值，AUTH-05 就还没修完。
		if _, err := store.GetByHandle(ctx, tenant, sess.ID); !errors.Is(err, sso.ErrNoSession) {
			t.Fatalf("token accepted as handle: %v", err)
		}
		// 句柄也不能当口令用：否则句柄泄漏等于会话被冒用。
		if _, err := store.Get(ctx, tenant, sess.Handle); !errors.Is(err, sso.ErrNoSession) {
			t.Fatalf("handle accepted as token: %v", err)
		}
	})

	t.Run("S15_HandleLookupIsTenantScoped", func(t *testing.T) {
		store := factory(t)
		tenant, user := ids(t)
		otherTenant, _ := ids(t)
		ctx := context.Background()
		t.Cleanup(func() { _ = store.DeleteUserSessions(ctx, tenant, user) })

		sess, err := store.Create(ctx, tenant, user, time.Hour)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		if _, err := store.GetByHandle(ctx, otherTenant, sess.Handle); !errors.Is(err, sso.ErrNoSession) {
			t.Fatalf("cross-tenant GetByHandle = %v, want ErrNoSession", err)
		}
		if err := store.DeleteByHandle(ctx, otherTenant, sess.Handle); err != nil {
			t.Fatalf("cross-tenant DeleteByHandle: %v", err)
		}
		if _, err := store.Get(ctx, tenant, sess.ID); err != nil {
			t.Fatalf("cross-tenant delete must not touch the session: %v", err)
		}
	})

	t.Run("S16_DeleteByHandleRemovesTokenAndIndex", func(t *testing.T) {
		store := factory(t)
		tenant, user := ids(t)
		ctx := context.Background()
		t.Cleanup(func() { _ = store.DeleteUserSessions(ctx, tenant, user) })

		sess, err := store.Create(ctx, tenant, user, time.Hour)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		if err := store.DeleteByHandle(ctx, tenant, sess.Handle); err != nil {
			t.Fatalf("DeleteByHandle: %v", err)
		}
		if _, err := store.GetByHandle(ctx, tenant, sess.Handle); !errors.Is(err, sso.ErrNoSession) {
			t.Fatalf("session still readable by handle: %v", err)
		}
		if _, err := store.Get(ctx, tenant, sess.ID); !errors.Is(err, sso.ErrNoSession) {
			t.Fatalf("session still readable by token: %v", err)
		}
		if list, err := store.ListByUser(ctx, tenant, user); err != nil || len(list) != 0 {
			t.Fatalf("deleted session still listed: %+v / %v", list, err)
		}
		// 幂等：重复删除不报错。
		if err := store.DeleteByHandle(ctx, tenant, sess.Handle); err != nil {
			t.Fatalf("second DeleteByHandle: %v", err)
		}
	})

	t.Run("S17_PruneStaleSessionsDeletesOnlyOldGenerations", func(t *testing.T) {
		store := factory(t)
		tenant, user := ids(t)
		_, otherUser := ids(t)
		ctx := context.Background()
		t.Cleanup(func() {
			_ = store.DeleteUserSessions(ctx, tenant, user)
			_ = store.DeleteUserSessions(ctx, tenant, otherUser)
		})

		old, err := store.Create(domain.WithCredentialVersion(ctx, 1), tenant, user, time.Hour)
		if err != nil {
			t.Fatalf("Create old: %v", err)
		}
		current, err := store.Create(domain.WithCredentialVersion(ctx, 2), tenant, user, time.Hour)
		if err != nil {
			t.Fatalf("Create current: %v", err)
		}
		other, err := store.Create(domain.WithCredentialVersion(ctx, 1), tenant, otherUser, time.Hour)
		if err != nil {
			t.Fatalf("Create other user: %v", err)
		}

		deleted, err := store.PruneStaleSessions(ctx, tenant, user, 2)
		if err != nil || deleted != 1 {
			t.Fatalf("PruneStaleSessions = (%d, %v), want (1, nil)", deleted, err)
		}
		if _, err := store.Get(ctx, tenant, old.ID); !errors.Is(err, sso.ErrNoSession) {
			t.Fatalf("stale session still readable by token: %v", err)
		}
		if _, err := store.GetByHandle(ctx, tenant, old.Handle); !errors.Is(err, sso.ErrNoSession) {
			t.Fatalf("stale session still readable by handle: %v", err)
		}
		if _, err := store.Get(ctx, tenant, current.ID); err != nil {
			t.Fatalf("current generation session removed: %v", err)
		}
		if _, err := store.Get(ctx, tenant, other.ID); err != nil {
			t.Fatalf("other user's session removed: %v", err)
		}
		list, err := store.ListByUser(ctx, tenant, user)
		if err != nil || len(list) != 1 || list[0].Handle != current.Handle {
			t.Fatalf("remaining sessions = %+v / %v, want only current generation", list, err)
		}
		if deleted, err := store.PruneStaleSessions(ctx, tenant, user, 2); err != nil || deleted != 0 {
			t.Fatalf("second PruneStaleSessions = (%d, %v), want (0, nil)", deleted, err)
		}
	})
}

// ids 为每次调用生成互不冲突的 tenant/user，避免同一次子测试内两次调用
// 落在同一纳秒而互相覆盖，也避免 Redis 残留影响断言。
func ids(t *testing.T) (tenant, user string) {
	t.Helper()
	suffix := fmt.Sprintf("%s_%d_%d", strings.ReplaceAll(t.Name(), "/", "_"),
		time.Now().UnixNano(), idSeq.Add(1))
	return "t_" + suffix, "u_" + suffix
}

package sso_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// staleChecker 模拟「凭据代际已推进」：会话本身还在，但代际不再有效。
type staleChecker struct{ err error }

func (c staleChecker) Check(context.Context, string, string, int64) error { return c.err }

type versionChecker struct{ current int64 }

func (c versionChecker) Check(_ context.Context, _, _ string, version int64) error {
	if version != c.current {
		return credentialstate.ErrInvalid
	}
	return nil
}

// 按句柄读会话同样是「读一个活会话」：代际失效后，设备列表与撤销路径
// 都不能把它当成有效主体。只给 Get 加校验会让这条旁路静默绕过代际。
func TestVersionedStoreAppliesGenerationCheckToHandleLookup(t *testing.T) {
	base := sso.NewMemoryStore()
	ctx := domain.WithCredentialVersion(context.Background(), 1)
	sess, err := base.Create(ctx, "t1", "u1", time.Hour)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	valid := sso.NewVersionedStore(base, staleChecker{})
	if _, err := valid.GetByHandle(context.Background(), "t1", sess.Handle); err != nil {
		t.Fatalf("valid generation must read by handle: %v", err)
	}

	stale := sso.NewVersionedStore(base, staleChecker{err: credentialstate.ErrInvalid})
	if _, err := stale.GetByHandle(context.Background(), "t1", sess.Handle); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("stale generation GetByHandle = %v, want ErrNoSession", err)
	}
	if _, err := stale.Get(context.Background(), "t1", sess.ID); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("stale generation Get = %v, want ErrNoSession", err)
	}
	listed, err := stale.ListByUser(context.Background(), "t1", "u1")
	if err != nil {
		t.Fatalf("stale ListByUser: %v", err)
	}
	if len(listed) != 0 {
		t.Fatalf("stale ListByUser returned %d sessions, want 0", len(listed))
	}
	activeListed, err := valid.ListByUser(context.Background(), "t1", "u1")
	if err != nil || len(activeListed) != 1 {
		t.Fatalf("valid ListByUser = (%d, %v), want (1, nil)", len(activeListed), err)
	}

	// 存储故障不是「会话不存在」：必须原样上抛，让入口映射成 503。
	down := sso.NewVersionedStore(base, staleChecker{err: errors.New("db down")})
	if _, err := down.GetByHandle(context.Background(), "t1", sess.Handle); err == nil || errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("store failure must not be reported as no session: %v", err)
	}
}

// R21 回归：同一请求列出多条会话时只读取一次权威账号状态，不按会话重复查库；
// 停用/不存在、存储故障与跨租户绑定错误保持原 fail-closed 语义。
type snapshotCountingChecker struct {
	current       int64
	checkCalls    int
	snapshotCalls int
	snapshotErr   error
}

func (c *snapshotCountingChecker) Check(_ context.Context, _, _ string, version int64) error {
	c.checkCalls++
	if c.snapshotErr != nil {
		return c.snapshotErr
	}
	if version != c.current {
		return credentialstate.ErrInvalid
	}
	return nil
}

func (c *snapshotCountingChecker) Snapshot(context.Context, string, string) (credentialstate.AccountState, error) {
	c.snapshotCalls++
	if c.snapshotErr != nil {
		return credentialstate.AccountState{}, c.snapshotErr
	}
	return credentialstate.AccountState{CredentialVersion: c.current}, nil
}

func TestVersionedStoreListByUserReadsAuthoritativeStateOnce(t *testing.T) {
	base := sso.NewMemoryStore()
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := base.Create(domain.WithCredentialVersion(ctx, 1), "t1", "u1", time.Hour); err != nil {
			t.Fatalf("Create stale: %v", err)
		}
	}
	for i := 0; i < 2; i++ {
		if _, err := base.Create(domain.WithCredentialVersion(ctx, 2), "t1", "u1", time.Hour); err != nil {
			t.Fatalf("Create current: %v", err)
		}
	}

	checker := &snapshotCountingChecker{current: 2}
	versioned := sso.NewVersionedStore(base, checker)
	listed, err := versioned.ListByUser(ctx, "t1", "u1")
	if err != nil {
		t.Fatalf("ListByUser: %v", err)
	}
	if len(listed) != 2 {
		t.Fatalf("ListByUser returned %d sessions, want 2 current-generation sessions", len(listed))
	}
	for _, sess := range listed {
		if sess.CredentialVersion != 2 {
			t.Fatalf("ListByUser returned generation %d, want 2", sess.CredentialVersion)
		}
	}
	if checker.snapshotCalls != 1 || checker.checkCalls != 0 {
		t.Fatalf("authoritative reads = snapshot:%d check:%d, want snapshot:1 check:0", checker.snapshotCalls, checker.checkCalls)
	}

	// 没有会话时无需读取账号状态。
	checker.snapshotCalls = 0
	if empty, err := versioned.ListByUser(ctx, "t1", "nobody"); err != nil || len(empty) != 0 {
		t.Fatalf("empty ListByUser = (%d, %v), want (0, nil)", len(empty), err)
	}
	if checker.snapshotCalls != 0 {
		t.Fatalf("empty list issued %d authoritative reads, want 0", checker.snapshotCalls)
	}
}

func TestVersionedStoreListByUserKeepsFailClosedSemantics(t *testing.T) {
	base := sso.NewMemoryStore()
	ctx := context.Background()
	if _, err := base.Create(domain.WithCredentialVersion(ctx, 2), "t1", "u1", time.Hour); err != nil {
		t.Fatalf("Create: %v", err)
	}

	t.Run("account disabled hides all sessions", func(t *testing.T) {
		checker := &snapshotCountingChecker{current: 2, snapshotErr: fmt.Errorf("%w: %w", credentialstate.ErrAccountDisabled, credentialstate.ErrInvalid)}
		listed, err := sso.NewVersionedStore(base, checker).ListByUser(ctx, "t1", "u1")
		if err != nil || len(listed) != 0 {
			t.Fatalf("disabled ListByUser = (%d, %v), want (0, nil)", len(listed), err)
		}
		if checker.snapshotCalls != 1 || checker.checkCalls != 0 {
			t.Fatalf("authoritative reads = snapshot:%d check:%d, want snapshot:1 check:0", checker.snapshotCalls, checker.checkCalls)
		}
	})

	t.Run("storage failure is returned", func(t *testing.T) {
		checker := &snapshotCountingChecker{current: 2, snapshotErr: errors.New("db down")}
		listed, err := sso.NewVersionedStore(base, checker).ListByUser(ctx, "t1", "u1")
		if err == nil || errors.Is(err, sso.ErrNoSession) {
			t.Fatalf("storage failure ListByUser = (%d, %v), want raw error", len(listed), err)
		}
		if checker.snapshotCalls != 1 || checker.checkCalls != 0 {
			t.Fatalf("authoritative reads = snapshot:%d check:%d, want snapshot:1 check:0", checker.snapshotCalls, checker.checkCalls)
		}
	})

	t.Run("cross-tenant bind failure is returned", func(t *testing.T) {
		checker := &snapshotCountingChecker{current: 2, snapshotErr: db.ErrTenantMismatch}
		listed, err := sso.NewVersionedStore(base, checker).ListByUser(ctx, "t1", "u1")
		if !errors.Is(err, db.ErrTenantMismatch) {
			t.Fatalf("cross-tenant ListByUser = (%d, %v), want ErrTenantMismatch", len(listed), err)
		}
		if checker.snapshotCalls != 1 || checker.checkCalls != 0 {
			t.Fatalf("authoritative reads = snapshot:%d check:%d, want snapshot:1 check:0", checker.snapshotCalls, checker.checkCalls)
		}
	})
}

// R06 回归：展示列表会过滤旧代际会话，清理必须走专用能力直接枚举并删除底层记录，
// 同时保留同代际及更新代际的会话。
func TestVersionedStorePruneStaleSessionsBypassesDisplayFilter(t *testing.T) {
	base := sso.NewMemoryStore()
	ctx := context.Background()
	old, err := base.Create(domain.WithCredentialVersion(ctx, 1), "t1", "u1", time.Hour)
	if err != nil {
		t.Fatalf("Create old: %v", err)
	}
	current, err := base.Create(domain.WithCredentialVersion(ctx, 2), "t1", "u1", time.Hour)
	if err != nil {
		t.Fatalf("Create current: %v", err)
	}

	versioned := sso.NewVersionedStore(base, versionChecker{current: 2})
	listed, err := versioned.ListByUser(ctx, "t1", "u1")
	if err != nil {
		t.Fatalf("ListByUser: %v", err)
	}
	if len(listed) != 1 || listed[0].Handle != current.Handle {
		t.Fatalf("display list = %+v, want only current generation", listed)
	}

	deleted, err := versioned.PruneStaleSessions(ctx, "t1", "u1", 2)
	if err != nil || deleted != 1 {
		t.Fatalf("PruneStaleSessions = (%d, %v), want (1, nil)", deleted, err)
	}
	if _, err := base.Get(ctx, "t1", old.ID); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("stale session survived in backing store: %v", err)
	}
	if _, err := base.GetByHandle(ctx, "t1", old.Handle); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("stale session handle survived in backing store: %v", err)
	}
	if _, err := versioned.Get(ctx, "t1", current.ID); err != nil {
		t.Fatalf("current generation session removed: %v", err)
	}
	// 幂等：重复清理不报错且不再删除任何会话。
	if deleted, err := versioned.PruneStaleSessions(ctx, "t1", "u1", 2); err != nil || deleted != 0 {
		t.Fatalf("second PruneStaleSessions = (%d, %v), want (0, nil)", deleted, err)
	}
}

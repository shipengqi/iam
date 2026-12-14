package consent_test

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/consent"
)

func TestGrantIncrementalConsentAndRevoke(t *testing.T) {
	ctx := context.Background()
	svc := consent.New(&consent.MemoryStore{})

	if err := svc.Grant(ctx, "t1", "u1", "app1", "openid profile"); err != nil {
		t.Fatal(err)
	}
	grant, err := svc.Active(ctx, "t1", "u1", "app1")
	if err != nil {
		t.Fatal(err)
	}
	if !consent.Satisfied(grant, "openid profile") || consent.Satisfied(grant, "openid email") {
		t.Fatalf("initial grant scopes = %q", grant.Scopes)
	}

	// 新增 scope 是增量同意；原有 scope 不丢失。
	if err := svc.Grant(ctx, "t1", "u1", "app1", "openid email"); err != nil {
		t.Fatal(err)
	}
	grant, err = svc.Active(ctx, "t1", "u1", "app1")
	if err != nil {
		t.Fatal(err)
	}
	if !consent.Satisfied(grant, "openid profile email") || grant.Version != 2 {
		t.Fatalf("incremental grant = %+v", grant)
	}

	if err := svc.Revoke(ctx, "t1", "u1", "app1"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Active(ctx, "t1", "u1", "app1"); !errors.Is(err, consent.ErrNoGrant) {
		t.Fatalf("revoked grant still active: %v", err)
	}
	// Revoke 幂等。
	if err := svc.Revoke(ctx, "t1", "u1", "app1"); err != nil {
		t.Fatal(err)
	}
}

// 每个 scope 都来自一次独立提交：并发的增量同意必须全部保留，版本逐次递增。
// Grant 若在 store 之外做 read-merge-write，后到的提交会把先到的覆盖掉。
func TestConcurrentGrantsKeepEveryScope(t *testing.T) {
	ctx := context.Background()
	svc := consent.New(&consent.MemoryStore{})
	requested := []string{"openid", "profile", "email", "phone", "address", "offline_access", "groups", "roles"}

	var wg sync.WaitGroup
	errs := make(chan error, len(requested))
	for _, scope := range requested {
		wg.Add(1)
		go func(scope string) {
			defer wg.Done()
			errs <- svc.Grant(ctx, "t1", "u1", "app1", scope)
		}(scope)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent grant failed: %v", err)
		}
	}

	grant, err := svc.Active(ctx, "t1", "u1", "app1")
	if err != nil {
		t.Fatal(err)
	}
	if !consent.Satisfied(grant, strings.Join(requested, " ")) {
		t.Fatalf("lost incremental scopes: %q", grant.Scopes)
	}
	if grant.Version != int64(len(requested)) {
		t.Fatalf("version = %d, want %d", grant.Version, len(requested))
	}
	if n := len(strings.Fields(grant.Scopes)); n != len(requested) {
		t.Fatalf("scopes deduped wrong: %q", grant.Scopes)
	}
}

// 撤销后重新同意是一条新记录：不复用 revoked 行，版本从 1 重新开始。
func TestGrantAfterRevokeStartsFreshRecord(t *testing.T) {
	ctx := context.Background()
	svc := consent.New(&consent.MemoryStore{})
	if err := svc.Grant(ctx, "t1", "u1", "app1", "openid"); err != nil {
		t.Fatal(err)
	}
	first, err := svc.Active(ctx, "t1", "u1", "app1")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Revoke(ctx, "t1", "u1", "app1"); err != nil {
		t.Fatal(err)
	}
	if err := svc.Grant(ctx, "t1", "u1", "app1", "email"); err != nil {
		t.Fatal(err)
	}
	second, err := svc.Active(ctx, "t1", "u1", "app1")
	if err != nil {
		t.Fatal(err)
	}
	if second.Version != 1 || second.Scopes != "email" {
		t.Fatalf("re-grant after revoke = %+v", second)
	}
	if second.ID == first.ID {
		t.Fatalf("re-grant reused revoked record id %q", second.ID)
	}
}

// 主键必须是随机值而不是时间戳：同一纳秒内的并发授权会撞主键。
func TestGrantIDIsRandomHex(t *testing.T) {
	ctx := context.Background()
	svc := consent.New(&consent.MemoryStore{})
	seen := map[string]bool{}
	for _, clientID := range []string{"app1", "app2", "app3", "app4"} {
		if err := svc.Grant(ctx, "t1", "u1", clientID, "openid"); err != nil {
			t.Fatal(err)
		}
		grant, err := svc.Active(ctx, "t1", "u1", clientID)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(grant.ID, "g_") || len(grant.ID) != 34 {
			t.Fatalf("grant id %q is not g_ + 32 hex chars", grant.ID)
		}
		if _, err := hex.DecodeString(strings.TrimPrefix(grant.ID, "g_")); err != nil {
			t.Fatalf("grant id %q is not hex: %v", grant.ID, err)
		}
		if seen[grant.ID] {
			t.Fatalf("duplicate grant id %q", grant.ID)
		}
		seen[grant.ID] = true
	}
}

func TestGateCheckerFailsClosed(t *testing.T) {
	ctx := context.Background()
	svc := consent.New(&consent.MemoryStore{})
	checker := &consent.GateChecker{
		Service:       svc,
		RequiresGrant: func(context.Context, string) (bool, error) { return true, nil },
	}

	if required, satisfied, err := checker.Check(ctx, "t1", "u1", "app1", "openid"); err != nil || !required || satisfied {
		t.Fatalf("no grant = %v/%v/%v", required, satisfied, err)
	}
	if err := svc.Grant(ctx, "t1", "u1", "app1", "openid profile"); err != nil {
		t.Fatal(err)
	}
	if required, satisfied, err := checker.Check(ctx, "t1", "u1", "app1", "openid profile"); err != nil || !required || !satisfied {
		t.Fatalf("covered grant = %v/%v/%v", required, satisfied, err)
	}
	if required, satisfied, err := checker.Check(ctx, "t1", "u1", "app1", "openid email"); err != nil || !required || satisfied {
		t.Fatalf("new scope must trigger consent = %v/%v/%v", required, satisfied, err)
	}
	if err := svc.Revoke(ctx, "t1", "u1", "app1"); err != nil {
		t.Fatal(err)
	}
	if required, satisfied, err := checker.Check(ctx, "t1", "u1", "app1", "openid"); err != nil || !required || satisfied {
		t.Fatalf("revoked grant = %v/%v/%v", required, satisfied, err)
	}
}

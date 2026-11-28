package rbac_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/rbac"
)

type countingStore struct {
	*memStore
	loads atomic.Int64
}

func (s *countingStore) LoadPolicies(ctx context.Context, tenantID string) ([]rbac.Policy, error) {
	s.loads.Add(1)
	return s.memStore.LoadPolicies(ctx, tenantID)
}

func TestSnapshotTTLReloadsExpiredPolicy(t *testing.T) {
	ctx := context.Background()
	store := &countingStore{memStore: newStore()}
	enforcer := rbac.NewWithTTL(store, 20*time.Millisecond)

	if _, err := enforcer.Check(ctx, "t_1", "u1", "/api/v1/users", "get"); err != nil {
		t.Fatal(err)
	}
	if _, err := enforcer.Check(ctx, "t_1", "u1", "/api/v1/users", "get"); err != nil {
		t.Fatal(err)
	}
	if got := store.loads.Load(); got != 1 {
		t.Fatalf("loads before expiry = %d, want 1", got)
	}
	time.Sleep(30 * time.Millisecond)
	if _, err := enforcer.Check(ctx, "t_1", "u1", "/api/v1/users", "get"); err != nil {
		t.Fatal(err)
	}
	if got := store.loads.Load(); got != 2 {
		t.Fatalf("loads after expiry = %d, want 2", got)
	}
}

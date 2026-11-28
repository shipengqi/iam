package auth_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	internalauth "github.com/iam-platform/iam/apps/admin-apiserver/internal/auth"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/rbac"
)

type countingPolicyStore struct {
	loads atomic.Int64
}

func (s *countingPolicyStore) LoadPolicies(context.Context, string) ([]rbac.Policy, error) {
	s.loads.Add(1)
	return nil, nil
}
func (s *countingPolicyStore) LoadRoleBindings(context.Context, string) ([]rbac.RoleBinding, error) {
	return nil, nil
}

func TestPolicyChangedEventInvalidatesSnapshot(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	queue := mq.NewMemoryQueue(16)
	defer queue.Close()

	store := &countingPolicyStore{}
	engine := rbac.New(store)
	if err := internalauth.StartPolicyInvalidator(ctx, queue, engine, "test-admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Check(ctx, "t_1", "u1", "/api/v1/users", "get"); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Check(ctx, "t_1", "u1", "/api/v1/users", "get"); err != nil {
		t.Fatal(err)
	}
	if got := store.loads.Load(); got != 1 {
		t.Fatalf("loads before event = %d", got)
	}

	publisher := internalauth.NewPolicyEventPublisher(queue)
	if err := publisher.Publish(ctx, "t_1", "role_1"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for store.loads.Load() == 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
		if _, err := engine.Check(ctx, "t_1", "u1", "/api/v1/users", "get"); err != nil {
			t.Fatal(err)
		}
	}
	if got := store.loads.Load(); got != 2 {
		t.Fatalf("loads after event = %d, want 2", got)
	}
}

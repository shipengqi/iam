package rbac_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/rbac"
)

// parallelStore 是带并发观测点的权威存储：LoadVersion 期间计数在途请求，
// 用于断言加载锁的粒度（跨租户并行、同租户串行）。
type parallelStore struct {
	*memStore
	delay       time.Duration
	inflight    atomic.Int64
	maxInflight atomic.Int64
	perTenant   sync.Map // tenantID → *atomic.Int64
	overlaps    atomic.Int64
	version     atomic.Int64
	versionErr  atomic.Value // error
}

func (s *parallelStore) LoadVersion(ctx context.Context, tenantID string) (int64, error) {
	cur := s.inflight.Add(1)
	for {
		max := s.maxInflight.Load()
		if cur <= max || s.maxInflight.CompareAndSwap(max, cur) {
			break
		}
	}
	counter, _ := s.perTenant.LoadOrStore(tenantID, new(atomic.Int64))
	tenantInflight := counter.(*atomic.Int64)
	if tenantInflight.Add(1) > 1 {
		s.overlaps.Add(1)
	}
	if s.delay > 0 {
		time.Sleep(s.delay)
	}
	tenantInflight.Add(-1)
	s.inflight.Add(-1)
	if err, ok := s.versionErr.Load().(error); ok && err != nil {
		return 0, err
	}
	return s.version.Load(), nil
}

func (s *parallelStore) LoadSnapshot(ctx context.Context, tenantID string) (rbac.PolicyView, error) {
	policies, err := s.memStore.LoadPolicies(ctx, tenantID)
	if err != nil {
		return rbac.PolicyView{}, err
	}
	bindings, err := s.memStore.LoadRoleBindings(ctx, tenantID)
	if err != nil {
		return rbac.PolicyView{}, err
	}
	return rbac.PolicyView{Version: s.version.Load(), Policies: policies, Bindings: bindings}, nil
}

// TestLoadLocksArePerTenant 证明不同租户的判定可以同时进入主库读取。
// 全局单锁时 maxInflight 恒为 1，租户数再多也无法提高吞吐。
func TestLoadLocksArePerTenant(t *testing.T) {
	ctx := context.Background()
	store := &parallelStore{memStore: newStore(), delay: 20 * time.Millisecond}
	e := rbac.New(store)

	const tenants, workers = 8, 50
	var wg sync.WaitGroup
	for i := 0; i < tenants; i++ {
		tenantID := fmt.Sprintf("t_%d", i)
		for j := 0; j < workers; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := e.Check(ctx, tenantID, "u1", "/api/v1/users", "get"); err != nil {
					t.Errorf("check %s: %v", tenantID, err)
				}
			}()
		}
	}
	wg.Wait()

	if got := store.maxInflight.Load(); got < 2 {
		t.Fatalf("max concurrent LoadVersion = %d, want > 1 (loads are still globally serialized)", got)
	}
	if got := store.overlaps.Load(); got != 0 {
		t.Fatalf("same-tenant loads overlapped %d times, want serialized", got)
	}
}

// TestLoadLockSerializesSameTenant 证明单租户内加载仍然串行——
// 这是「旧 loader 不覆盖新 loader」的前提。
func TestLoadLockSerializesSameTenant(t *testing.T) {
	ctx := context.Background()
	store := &parallelStore{memStore: newStore(), delay: 5 * time.Millisecond}
	e := rbac.New(store)

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := e.Check(ctx, "t_1", "u1", "/api/v1/users", "get"); err != nil {
				t.Errorf("check: %v", err)
			}
		}()
	}
	wg.Wait()

	if got := store.overlaps.Load(); got != 0 {
		t.Fatalf("same-tenant concurrent loads = %d, want 0", got)
	}
}

// TestVersionErrorIsFailClosed 证明 LoadVersion 失败时不会退回旧快照。
func TestVersionErrorIsFailClosed(t *testing.T) {
	ctx := context.Background()
	store := &parallelStore{memStore: newStore()}
	e := rbac.New(store)

	ok, err := e.Check(ctx, "t_1", "u1", "/api/v1/users", "get")
	if err != nil || !ok {
		t.Fatalf("warmup check = %v / %v, want allowed", ok, err)
	}
	store.versionErr.Store(errors.New("primary unavailable"))
	ok, err = e.Check(ctx, "t_1", "u1", "/api/v1/users", "get")
	if err == nil {
		t.Fatal("expected error when version read fails, got nil (stale snapshot was used)")
	}
	if ok {
		t.Fatal("must not allow on version read failure")
	}
}

// TestRevocationVisibleWithoutInvalidate 是 ADR-0004 的回归：撤销后下一次判定
// 必须读主库新状态，不依赖 TTL 或 MQ 推送。
func TestRevocationVisibleWithoutInvalidate(t *testing.T) {
	ctx := context.Background()
	store := &parallelStore{memStore: newStore()}
	store.version.Store(1)
	e := rbac.NewWithTTL(store, time.Hour)

	if ok, err := e.Check(ctx, "t_1", "u2", "/api/v1/users", "get"); err != nil || !ok {
		t.Fatalf("viewer should read users: %v / %v", ok, err)
	}

	store.bindings["t_1"] = nil
	store.version.Store(2)

	if ok, err := e.Check(ctx, "t_1", "u2", "/api/v1/users", "get"); err != nil || ok {
		t.Fatalf("after revoke check = %v / %v, want denied", ok, err)
	}
}

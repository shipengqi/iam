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

// parallelStore 是带并发观测点的权威存储：LoadVersion / LoadSnapshot 期间
// 分别计数在途请求，用于断言版本探测不被租户加载锁串行化、而快照重载仍然
// 同租户串行。
type parallelStore struct {
	*memStore
	delay       time.Duration
	inflight    atomic.Int64
	maxInflight atomic.Int64
	perTenant   sync.Map // tenantID → *atomic.Int64
	overlaps    atomic.Int64
	version     atomic.Int64
	versionErr  atomic.Value // error

	snapshotLoads    atomic.Int64
	snapshotInflight atomic.Int64
	snapshotMax      atomic.Int64
	snapshotTenant   sync.Map // tenantID → *atomic.Int64
	snapshotOverlaps atomic.Int64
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
	s.snapshotLoads.Add(1)
	cur := s.snapshotInflight.Add(1)
	for {
		max := s.snapshotMax.Load()
		if cur <= max || s.snapshotMax.CompareAndSwap(max, cur) {
			break
		}
	}
	counter, _ := s.snapshotTenant.LoadOrStore(tenantID, new(atomic.Int64))
	tenantInflight := counter.(*atomic.Int64)
	if tenantInflight.Add(1) > 1 {
		s.snapshotOverlaps.Add(1)
	}
	if s.delay > 0 {
		time.Sleep(s.delay)
	}
	tenantInflight.Add(-1)
	s.snapshotInflight.Add(-1)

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
	if got := store.snapshotOverlaps.Load(); got != 0 {
		t.Fatalf("same-tenant snapshot reloads overlapped %d times, want serialized", got)
	}
}

// TestCacheHitChecksRunConcurrently 是 CORE-07 的回归：权威版本探测是每次判定
// 都要做的读取，它不能落在租户加载锁里，否则同一租户的并发判定退化到
// 1/DB_RTT。快照已命中时，并发判定必须能同时在途。
func TestCacheHitChecksRunConcurrently(t *testing.T) {
	ctx := context.Background()
	store := &parallelStore{memStore: newStore(), delay: 10 * time.Millisecond}
	e := rbac.New(store)

	if _, err := e.Check(ctx, "t_1", "u1", "/api/v1/users", "get"); err != nil {
		t.Fatalf("warmup check: %v", err)
	}
	store.inflight.Store(0)
	store.maxInflight.Store(0)
	store.snapshotLoads.Store(0)

	const workers = 50
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := e.Check(ctx, "t_1", "u1", "/api/v1/users", "get"); err != nil {
				t.Errorf("check: %v", err)
			}
		}()
	}
	wg.Wait()

	if got := store.maxInflight.Load(); got < 2 {
		t.Fatalf("max concurrent LoadVersion on cache hit = %d, want > 1 (version probe is still serialized by the tenant load lock)", got)
	}
	if got := store.overlaps.Load(); got == 0 {
		t.Fatal("same-tenant version probes never overlapped, want concurrent probing")
	}
	if got := store.snapshotLoads.Load(); got != 0 {
		t.Fatalf("snapshot reloads on warm cache = %d, want 0", got)
	}
}

// TestSnapshotReloadSerializesSameTenant 证明单租户内重载仍然串行——
// 这是「旧 loader 不覆盖新 loader」的前提。
func TestSnapshotReloadSerializesSameTenant(t *testing.T) {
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

	if got := store.snapshotOverlaps.Load(); got != 0 {
		t.Fatalf("same-tenant concurrent snapshot loads = %d, want 0", got)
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

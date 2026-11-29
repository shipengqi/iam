package rolesnapshot_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/rolesnapshot"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type fakeSource struct {
	mu    sync.Mutex
	data  map[string]map[string][]string
	calls map[string]int
	err   error
	delay time.Duration
}

func newFakeSource() *fakeSource {
	return &fakeSource{
		data: map[string]map[string][]string{}, calls: map[string]int{},
	}
}

func (f *fakeSource) LoadTenantRoles(_ context.Context, tenantID string) (map[string][]string, error) {
	f.mu.Lock()
	f.calls[tenantID]++
	err, delay := f.err, f.delay
	f.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.data[tenantID], nil
}

func (f *fakeSource) set(tenantID string, data map[string][]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.data[tenantID] = data
}

func (f *fakeSource) callCount(tenantID string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[tenantID]
}

func isUnavailable(err error) bool {
	apiErr, ok := err.(*response.APIError)
	return ok && apiErr.Code == response.CodeStateUnavailable
}

// TestSnapshotLoadsOnceAndReuses 证明快照命中后不再触达底层 source。
func TestSnapshotLoadsOnceAndReuses(t *testing.T) {
	src := newFakeSource()
	src.set("t1", map[string][]string{"u1": {"admin", "dev"}, "u2": {"viewer"}})
	svc := rolesnapshot.New(src, time.Minute)

	for i := 0; i < 3; i++ {
		roles, err := svc.RolesFor(context.Background(), "t1", "u1")
		if err != nil || len(roles) != 2 || roles[0] != "admin" {
			t.Fatalf("roles #%d = %v, err = %v", i, roles, err)
		}
	}
	if got := src.callCount("t1"); got != 1 {
		t.Fatalf("source loads = %d, want 1", got)
	}
}

// TestSnapshotInvalidateReloads 证明 MQ 失效后下次读取重新加载。
func TestSnapshotInvalidateReloads(t *testing.T) {
	src := newFakeSource()
	src.set("t1", map[string][]string{"u1": {"admin"}})
	svc := rolesnapshot.New(src, time.Minute)

	if _, err := svc.RolesFor(context.Background(), "t1", "u1"); err != nil {
		t.Fatal(err)
	}
	src.set("t1", map[string][]string{"u1": {"viewer"}})
	svc.Invalidate("t1")

	roles, err := svc.RolesFor(context.Background(), "t1", "u1")
	if err != nil || len(roles) != 1 || roles[0] != "viewer" {
		t.Fatalf("roles after invalidate = %v, err = %v", roles, err)
	}
	if got := src.callCount("t1"); got != 2 {
		t.Fatalf("source loads = %d, want 2", got)
	}
}

// TestSnapshotTenantIsolation 不同租户快照互不影响。
func TestSnapshotTenantIsolation(t *testing.T) {
	src := newFakeSource()
	src.set("t1", map[string][]string{"u1": {"admin"}})
	src.set("t2", map[string][]string{"u1": {"viewer"}})
	svc := rolesnapshot.New(src, time.Minute)

	r1, err := svc.RolesFor(context.Background(), "t1", "u1")
	if err != nil || len(r1) != 1 || r1[0] != "admin" {
		t.Fatalf("t1 roles = %v, err = %v", r1, err)
	}
	r2, err := svc.RolesFor(context.Background(), "t2", "u1")
	if err != nil || len(r2) != 1 || r2[0] != "viewer" {
		t.Fatalf("t2 roles = %v, err = %v", r2, err)
	}
	svc.Invalidate("t1")
	r2, err = svc.RolesFor(context.Background(), "t2", "u1")
	if err != nil || len(r2) != 1 || r2[0] != "viewer" {
		t.Fatalf("t2 roles after t1 invalidate = %v, err = %v", r2, err)
	}
}

// TestSnapshotFailClosedOnLoadError 加载失败返回精确 503，不降级为空角色放行。
func TestSnapshotFailClosedOnLoadError(t *testing.T) {
	src := newFakeSource()
	src.err = errors.New("db connection refused: secret-host:5432")
	svc := rolesnapshot.New(src, time.Minute)

	roles, err := svc.RolesFor(context.Background(), "t1", "u1")
	if !isUnavailable(err) {
		t.Fatalf("err = %v, want STATE_UNAVAILABLE", err)
	}
	if roles != nil {
		t.Fatalf("roles = %v, want nil on failure", roles)
	}
	// 底层错误不得回吐给调用方（防 DSN 泄漏）。
	apiErr := err.(*response.APIError)
	if apiErr.Details != nil {
		t.Fatalf("error details must not leak underlying cause: %v", apiErr.Details)
	}
}

// TestSnapshotEmptyRolesIsValid 用户无角色是合法空结果，不是错误。
func TestSnapshotEmptyRolesIsValid(t *testing.T) {
	src := newFakeSource()
	src.set("t1", map[string][]string{})
	svc := rolesnapshot.New(src, time.Minute)

	roles, err := svc.RolesFor(context.Background(), "t1", "unknown")
	if err != nil {
		t.Fatalf("empty roles should not error: %v", err)
	}
	if roles == nil || len(roles) != 0 {
		t.Fatalf("roles = %v, want non-nil empty slice", roles)
	}
}

// TestSnapshotConcurrentLoadsDeduplicated 同租户 8 路并发只加载一次。
func TestSnapshotConcurrentLoadsDeduplicated(t *testing.T) {
	src := newFakeSource()
	src.set("t1", map[string][]string{"u1": {"dev"}})
	src.delay = 20 * time.Millisecond
	svc := rolesnapshot.New(src, time.Minute)

	var wg sync.WaitGroup
	var bad atomic.Int64
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			roles, err := svc.RolesFor(context.Background(), "t1", "u1")
			if err != nil || len(roles) != 1 {
				bad.Add(1)
			}
		}()
	}
	wg.Wait()
	if bad.Load() != 0 {
		t.Fatalf("%d concurrent reads failed", bad.Load())
	}
	if got := src.callCount("t1"); got != 1 {
		t.Fatalf("source loads = %d, want 1 under concurrency", got)
	}
}

// TestSnapshotTTLExpires 过期后重新加载（MQ 失效丢失时的兜底）。
func TestSnapshotTTLExpires(t *testing.T) {
	src := newFakeSource()
	src.set("t1", map[string][]string{"u1": {"old"}})
	svc := rolesnapshot.New(src, 10*time.Millisecond)

	if _, err := svc.RolesFor(context.Background(), "t1", "u1"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	src.set("t1", map[string][]string{"u1": {"new"}})
	roles, err := svc.RolesFor(context.Background(), "t1", "u1")
	if err != nil || len(roles) != 1 || roles[0] != "new" {
		t.Fatalf("roles after TTL = %v, err = %v", roles, err)
	}
	if got := src.callCount("t1"); got != 2 {
		t.Fatalf("source loads = %d, want 2 after TTL expiry", got)
	}
}

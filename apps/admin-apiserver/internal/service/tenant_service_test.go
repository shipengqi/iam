package service_test

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type memoryTenantRepo struct {
	mu     sync.RWMutex
	byID   map[string]*domain.Tenant
	byCode map[string]*domain.Tenant
	order  []string
}

func newMemoryTenantRepo() *memoryTenantRepo {
	return &memoryTenantRepo{byID: map[string]*domain.Tenant{}, byCode: map[string]*domain.Tenant{}}
}

func (r *memoryTenantRepo) Create(ctx context.Context, t *domain.Tenant) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	clone := *t
	r.byID[t.ID] = &clone
	r.byCode[t.Code] = &clone
	r.order = append(r.order, t.ID)
	return nil
}

func (r *memoryTenantRepo) GetByID(ctx context.Context, id string) (*domain.Tenant, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.byID[id]
	if !ok {
		return nil, repository.ErrNotFound
	}
	clone := *t
	return &clone, nil
}

func (r *memoryTenantRepo) GetByCode(ctx context.Context, code string) (*domain.Tenant, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.byCode[code]
	if !ok {
		return nil, repository.ErrNotFound
	}
	clone := *t
	return &clone, nil
}

func (r *memoryTenantRepo) List(ctx context.Context, offset, limit int) ([]domain.Tenant, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]domain.Tenant, 0, len(r.order))
	for i := len(r.order) - 1; i >= 0; i-- {
		out = append(out, *r.byID[r.order[i]])
	}
	if offset >= len(out) {
		return []domain.Tenant{}, nil
	}
	end := offset + limit
	if end > len(out) {
		end = len(out)
	}
	return out[offset:end], nil
}

func (r *memoryTenantRepo) Update(ctx context.Context, t *domain.Tenant) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	clone := *t
	r.byID[t.ID] = &clone
	r.byCode[t.Code] = &clone
	return nil
}

func (r *memoryTenantRepo) Delete(ctx context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if t, ok := r.byID[id]; ok {
		delete(r.byCode, t.Code)
	}
	delete(r.byID, id)
	return nil
}

func (r *memoryTenantRepo) ExistsByCode(ctx context.Context, code string) (bool, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.byCode[code]
	return ok, nil
}

func (r *memoryTenantRepo) BumpPolicyVersion(_ context.Context, tenantID string) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.byID[tenantID]
	if !ok {
		return 0, repository.ErrNotFound
	}
	t.PolicyVersion++
	return t.PolicyVersion, nil
}

func TestTenantCreateSuccess(t *testing.T) {
	svc := service.NewTenantService(newMemoryTenantRepo())
	got, err := svc.Create(context.Background(), service.TenantCreateInput{Code: "  ACME-Corp  ", Name: "  Acme  ", Domain: "acme.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Code != "acme-corp" || got.Name != "Acme" {
		t.Fatalf("normalized fields wrong: %+v", got)
	}
	if got.Status != "active" || got.StorageMode != "shared" || got.PolicyVersion != 1 {
		t.Fatalf("defaults wrong: %+v", got)
	}
	if !strings.HasPrefix(got.ID, "t_") {
		t.Fatalf("id = %q", got.ID)
	}
}

func TestTenantRegionValidation(t *testing.T) {
	svc := service.NewTenantService(newMemoryTenantRepo())
	got, err := svc.Create(context.Background(), service.TenantCreateInput{
		Code: "region-tenant", Name: "Region", Region: " CN-North-1 ",
	})
	if err != nil || got.Region != "cn-north-1" {
		t.Fatalf("region create = %+v, err = %v", got, err)
	}
	for _, region := range []string{"CN North", "x!", strings.Repeat("a", 33)} {
		if _, err := svc.Create(context.Background(), service.TenantCreateInput{
			Code: "bad-region-" + strconv.Itoa(len(region)), Name: "Bad", Region: region,
		}); err == nil {
			t.Fatalf("region %q should fail", region)
		}
	}
}

func TestTenantCreateRejectsBadCode(t *testing.T) {
	svc := service.NewTenantService(newMemoryTenantRepo())
	for _, code := range []string{"a", "bad code", "x!", ""} {
		_, err := svc.Create(context.Background(), service.TenantCreateInput{Code: code, Name: "X"})
		if err == nil {
			t.Errorf("code %q should be rejected", code)
			continue
		}
		apiErr, ok := err.(*response.APIError)
		if !ok || apiErr.Code != response.CodeValidation {
			t.Errorf("code %q: expected VALIDATION_ERROR, got %v", code, err)
		}
	}
}

func TestTenantCreateNormalizesUppercase(t *testing.T) {
	svc := service.NewTenantService(newMemoryTenantRepo())
	got, err := svc.Create(context.Background(), service.TenantCreateInput{Code: "UPPER", Name: "X"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Code != "upper" {
		t.Fatalf("code = %q, want lowercased upper", got.Code)
	}
}

func TestTenantCreateDuplicateCode(t *testing.T) {
	repo := newMemoryTenantRepo()
	svc := service.NewTenantService(repo)
	if _, err := svc.Create(context.Background(), service.TenantCreateInput{Code: "acme", Name: "Acme"}); err != nil {
		t.Fatal(err)
	}
	_, err := svc.Create(context.Background(), service.TenantCreateInput{Code: "acme", Name: "Other"})
	if apiErr, ok := err.(*response.APIError); !ok || apiErr.Code != response.CodeConflict {
		t.Fatalf("expected CONFLICT, got %v", err)
	}
}

func TestTenantUpdateAndPagination(t *testing.T) {
	repo := newMemoryTenantRepo()
	svc := service.NewTenantService(repo)
	created, _ := svc.Create(context.Background(), service.TenantCreateInput{Code: "acme", Name: "Acme"})

	name := "Acme Renamed"
	status := "suspended"
	got, err := svc.Update(context.Background(), created.ID, service.TenantUpdateInput{Name: &name, Status: &status})
	if err != nil || got.Name != name || got.Status != status {
		t.Fatalf("update failed: %+v %v", got, err)
	}
	if got.PolicyVersion != 2 {
		t.Fatalf("status change must bump policy_version, got %d", got.PolicyVersion)
	}

	list, err := svc.List(context.Background(), 0, 10)
	if err != nil || len(list) != 1 {
		t.Fatalf("list = %d, err = %v", len(list), err)
	}
	if _, err := svc.List(context.Background(), 0, 101); err == nil {
		t.Fatal("limit > 100 should be rejected")
	}
}

// TestTenantStatusChangeBumpsPolicyVersion 证明状态变化会让 auth 侧 version 对账
// 立即重载生命周期，不必等待 TTL 或 MQ。
func TestTenantStatusChangeBumpsPolicyVersion(t *testing.T) {
	repo := newMemoryTenantRepo()
	svc := service.NewTenantService(repo)
	created, err := svc.Create(context.Background(), service.TenantCreateInput{Code: "status-tenant", Name: "Status"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	active := "active"
	got, err := svc.Update(ctx, created.ID, service.TenantUpdateInput{Status: &active})
	if err != nil || got.PolicyVersion != 1 {
		t.Fatalf("same status must not bump version: %+v %v", got, err)
	}
	suspended := "suspended"
	got, err = svc.Update(ctx, created.ID, service.TenantUpdateInput{Status: &suspended})
	if err != nil || got.PolicyVersion != 2 {
		t.Fatalf("status change must bump version: %+v %v", got, err)
	}
	stored, err := repo.GetByID(ctx, created.ID)
	if err != nil || stored.Status != suspended || stored.PolicyVersion != 2 {
		t.Fatalf("stored tenant = %+v, err = %v", stored, err)
	}
}

// TestTenantRegionChangeBumpsPolicyVersion 证明地域变化会让 auth 侧 version 对账立即发现。
func TestTenantRegionChangeBumpsPolicyVersion(t *testing.T) {
	repo := newMemoryTenantRepo()
	svc := service.NewTenantService(repo)
	created, err := svc.Create(context.Background(), service.TenantCreateInput{
		Code: "region-tenant", Name: "Region", Region: "cn-north-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	same := "CN-NORTH-1" // 规范化后与原值相同
	got, err := svc.Update(ctx, created.ID, service.TenantUpdateInput{Region: &same})
	if err != nil || got.PolicyVersion != 1 {
		t.Fatalf("same region must not bump version: %+v %v", got, err)
	}
	east := "cn-east-1"
	got, err = svc.Update(ctx, created.ID, service.TenantUpdateInput{Region: &east})
	if err != nil {
		t.Fatal(err)
	}
	if got.Region != east || got.PolicyVersion != 2 {
		t.Fatalf("region change must bump version: %+v", got)
	}
	// 名称变化不应再次递增。
	name := "Renamed"
	got, err = svc.Update(ctx, created.ID, service.TenantUpdateInput{Name: &name})
	if err != nil || got.PolicyVersion != 2 {
		t.Fatalf("name change must not bump version: %+v %v", got, err)
	}
}

func TestTenantNotFound(t *testing.T) {
	svc := service.NewTenantService(newMemoryTenantRepo())
	_, err := svc.Get(context.Background(), "missing")
	if apiErr, ok := err.(*response.APIError); !ok || apiErr.Code != response.CodeNotFound {
		t.Fatalf("expected NOT_FOUND, got %v", err)
	}
}

// spyBumper 记录 Bump 调用，模拟 policychange.Service 的原子递增 + 广播。
// 用它证明 Update/UpdateConfig 走的是编排器而非 stale 的 t.PolicyVersion++。
type spyBumper struct {
	calls   int
	tenant  string
	version int64
}

func (b *spyBumper) Bump(_ context.Context, tenantID string, _ ...string) (int64, error) {
	b.calls++
	b.tenant = tenantID
	b.version++
	return b.version, nil
}

// TestTenantMutationsBumpViaOrchestrator 锁定版本递增的唯一入口：地域变化与策略
// 配置变化都必须经 bumper，并且返回值回读为新版本；纯 name/status 变化不触发。
func TestTenantMutationsBumpViaOrchestrator(t *testing.T) {
	repo := newMemoryTenantRepo()
	svc := service.NewTenantService(repo)
	bumper := &spyBumper{}
	svc.SetVersionBumper(bumper)
	ctx := context.Background()

	created, err := svc.Create(ctx, service.TenantCreateInput{Code: "bump-tenant", Name: "Bump", Region: "cn-north-1"})
	if err != nil {
		t.Fatal(err)
	}

	// name 变化不应 bump。
	name := "Renamed"
	if _, err := svc.Update(ctx, created.ID, service.TenantUpdateInput{Name: &name}); err != nil {
		t.Fatal(err)
	}
	if bumper.calls != 0 {
		t.Fatalf("name change must not bump, got %d calls", bumper.calls)
	}

	// 地域变化必须 bump，且回读新版本。
	east := "cn-east-1"
	got, err := svc.Update(ctx, created.ID, service.TenantUpdateInput{Region: &east})
	if err != nil {
		t.Fatal(err)
	}
	if bumper.calls != 1 || bumper.tenant != created.ID {
		t.Fatalf("region change must bump exactly once for tenant, calls=%d tenant=%q", bumper.calls, bumper.tenant)
	}
	if got.PolicyVersion != 1 {
		t.Fatalf("returned version must be bumped value 1, got %d", got.PolicyVersion)
	}

	// 策略配置变化必须 bump。
	cfg := domain.DefaultTenantConfig()
	if _, err := svc.UpdateConfig(ctx, created.ID, cfg); err != nil {
		t.Fatal(err)
	}
	if bumper.calls != 2 {
		t.Fatalf("config change must bump, got %d calls", bumper.calls)
	}
}

// TestTenantBumpFailurePropagates 证明 bump 失败时服务返回错误，业务写不会被
// 误报成功——运维能据此发现版本对账链路故障，而不是静默产生版本漂移。
func TestTenantBumpFailurePropagates(t *testing.T) {
	repo := newMemoryTenantRepo()
	svc := service.NewTenantService(repo)
	svc.SetVersionBumper(&failingBumper{})
	ctx := context.Background()
	created, err := svc.Create(ctx, service.TenantCreateInput{Code: "fail-bump", Name: "Fail", Region: "cn-north-1"})
	if err != nil {
		t.Fatal(err)
	}
	east := "cn-east-1"
	if _, err := svc.Update(ctx, created.ID, service.TenantUpdateInput{Region: &east}); err == nil {
		t.Fatal("bump failure must propagate as error")
	}
}

type failingBumper struct{}

func (failingBumper) Bump(_ context.Context, _ string, _ ...string) (int64, error) {
	return 0, errors.New("mq down")
}

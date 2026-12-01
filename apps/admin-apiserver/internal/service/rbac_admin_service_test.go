package service_test

import (
	"context"
	"errors"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
)

// stubRBACRepo 只实现 CreateBinding 的引用校验路径所需方法；其余方法 panic，
// 确保测试不会意外走到未实现分支。
type stubRBACRepo struct {
	roles     map[string]*domain.Role
	created   []*domain.RoleBinding
	createErr error
}

func newStubRBACRepo() *stubRBACRepo { return &stubRBACRepo{roles: map[string]*domain.Role{}} }

func (r *stubRBACRepo) GetRole(_ context.Context, id string) (*domain.Role, error) {
	role, ok := r.roles[id]
	if !ok {
		return nil, repository.ErrNotFound
	}
	clone := *role
	return &clone, nil
}
func (r *stubRBACRepo) CreateBinding(_ context.Context, b *domain.RoleBinding) error {
	if r.createErr != nil {
		return r.createErr
	}
	r.created = append(r.created, b)
	return nil
}

// 其余方法不被 CreateBinding 校验路径调用。
func (r *stubRBACRepo) CreateRole(context.Context, *domain.Role) error { panic("unexpected") }
func (r *stubRBACRepo) ListRoles(context.Context, int, int) ([]domain.Role, int64, error) {
	panic("unexpected")
}
func (r *stubRBACRepo) UpdateRole(context.Context, *domain.Role) error { panic("unexpected") }
func (r *stubRBACRepo) DeleteRole(context.Context, string) error       { panic("unexpected") }
func (r *stubRBACRepo) CreatePermission(context.Context, *domain.Permission) error {
	panic("unexpected")
}
func (r *stubRBACRepo) GetPermission(context.Context, string) (*domain.Permission, error) {
	panic("unexpected")
}
func (r *stubRBACRepo) ListPermissions(context.Context, int, int) ([]domain.Permission, int64, error) {
	panic("unexpected")
}
func (r *stubRBACRepo) DeletePermission(context.Context, string) error { panic("unexpected") }
func (r *stubRBACRepo) GetBinding(context.Context, string) (*domain.RoleBinding, error) {
	panic("unexpected")
}
func (r *stubRBACRepo) ListBindings(context.Context, string) ([]domain.RoleBinding, error) {
	panic("unexpected")
}
func (r *stubRBACRepo) DeleteBinding(context.Context, string) error { panic("unexpected") }
func (r *stubRBACRepo) GrantPermission(context.Context, string, string, string) error {
	panic("unexpected")
}
func (r *stubRBACRepo) RevokePermission(context.Context, string, string, string) error {
	panic("unexpected")
}
func (r *stubRBACRepo) ListRolePermissions(context.Context, string) ([]domain.RolePermission, error) {
	panic("unexpected")
}

func bindingFixture(t *testing.T) (*service.RBACAdminService, *stubRBACRepo, *repository.MemoryUserRepository, *repository.MemoryOrgRepository) {
	t.Helper()
	rbac := newStubRBACRepo()
	users := repository.NewMemoryUserRepository()
	orgs := repository.NewMemoryOrgRepository()
	svc := service.NewRBACAdminService(rbac)
	svc.SetEntityLookup(users, orgs)

	// 当前租户 t_1：user u1 / role r1 / org o1。
	ctx := context.Background()
	_ = users.Create(ctx, &domain.User{ID: "u1", TenantID: "t_1", Username: "u1"})
	_ = users.Create(ctx, &domain.User{ID: "u2", TenantID: "t_2", Username: "u2"}) // 跨租户
	rbac.roles["r1"] = &domain.Role{ID: "r1", TenantID: "t_1", Code: "role1"}
	rbac.roles["r2"] = &domain.Role{ID: "r2", TenantID: "t_2", Code: "role2"} // 跨租户
	_ = orgs.Create(ctx, &domain.Org{ID: "o1", TenantID: "t_1", Code: "org1", Path: "/o1"})
	_ = orgs.Create(ctx, &domain.Org{ID: "o2", TenantID: "t_2", Code: "org2", Path: "/o2"}) // 跨租户
	return svc, rbac, users, orgs
}

func bindingCtx() context.Context { return domain.WithTenant(context.Background(), "t_1") }

func TestCreateBindingRejectsCrossTenantUser(t *testing.T) {
	svc, rbac, _, _ := bindingFixture(t)
	_, err := svc.CreateBinding(bindingCtx(), service.BindingInput{UserID: "u2", RoleID: "r1"})
	if !errors.Is(err, repository.ErrTenantMismatch) {
		t.Fatalf("cross-tenant user must be rejected with ErrTenantMismatch, got %v", err)
	}
	if len(rbac.created) != 0 {
		t.Fatalf("no binding should be created, got %d", len(rbac.created))
	}
}

func TestCreateBindingRejectsCrossTenantRole(t *testing.T) {
	svc, rbac, _, _ := bindingFixture(t)
	_, err := svc.CreateBinding(bindingCtx(), service.BindingInput{UserID: "u1", RoleID: "r2"})
	if err == nil {
		t.Fatalf("cross-tenant role must be rejected, got %v", err)
	}
	if len(rbac.created) != 0 {
		t.Fatalf("no binding should be created, got %d", len(rbac.created))
	}
}

func TestCreateBindingRejectsCrossTenantOrg(t *testing.T) {
	svc, rbac, _, _ := bindingFixture(t)
	_, err := svc.CreateBinding(bindingCtx(), service.BindingInput{UserID: "u1", RoleID: "r1", OrgID: "o2"})
	if !errors.Is(err, repository.ErrTenantMismatch) {
		t.Fatalf("cross-tenant org must be rejected with ErrTenantMismatch, got %v", err)
	}
	if len(rbac.created) != 0 {
		t.Fatalf("no binding should be created, got %d", len(rbac.created))
	}
}

func TestCreateBindingAcceptsSameTenantRefs(t *testing.T) {
	svc, rbac, _, _ := bindingFixture(t)
	got, err := svc.CreateBinding(bindingCtx(), service.BindingInput{UserID: "u1", RoleID: "r1", OrgID: "o1", Inherit: true})
	if err != nil {
		t.Fatalf("same-tenant binding should succeed: %v", err)
	}
	if got.TenantID != "t_1" || got.UserID != "u1" || got.RoleID != "r1" || got.OrgID != "o1" || !got.Inherit {
		t.Fatalf("unexpected binding: %+v", got)
	}
	if len(rbac.created) != 1 {
		t.Fatalf("expected exactly one binding, got %d", len(rbac.created))
	}
}

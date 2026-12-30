package service_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
)

// stubRBACRepo 只实现 CreateBinding 的引用校验路径所需方法；其余方法 panic，
// 确保测试不会意外走到未实现分支。集合读会记录下推的组织范围，
// 并按仓储契约在返回前应用同一套可见性规则。
type stubRBACRepo struct {
	roles                     map[string]*domain.Role
	created                   []*domain.RoleBinding
	bindings                  []domain.RoleBinding
	rolesPage                 []domain.Role
	permissionsPage           []domain.Permission
	bindingsPage              []domain.RoleBinding
	rolePermissions           []domain.RolePermission
	exclusions                []domain.RoleExclusion
	createErr                 error
	rolesScope                datascope.Scope
	rolesPageLimit            int
	bindingsScope             datascope.Scope
	bindingsPageScope         datascope.Scope
	bindingsPageLimit         int
	rolePermissionBatchCalls  int
	rolePermissionSingleCalls int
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
func (r *stubRBACRepo) ListRoles(_ context.Context, q string, scope datascope.Scope, offset, limit int, orgID string) ([]domain.Role, int64, error) {
	r.rolesScope = scope
	r.rolesPageLimit = limit
	rows := make([]domain.Role, 0, len(r.rolesPage))
	for _, role := range r.rolesPage {
		if q != "" && !strings.Contains(role.Code, q) && !strings.Contains(role.Name, q) {
			continue
		}
		// 与 GORM 仓储一致：组织范围在返回前生效，租户级角色与范围外
		// 组织的角色不进结果集。
		if !scope.TenantWide && (role.ScopeType != domain.ScopeOrganization || !scope.Allows(role.OrgID)) {
			continue
		}
		rows = append(rows, role)
	}
	total := int64(len(rows))
	return stubPage(rows, offset, limit), total, nil
}
func (r *stubRBACRepo) UpdateRole(context.Context, *domain.Role) error { panic("unexpected") }
func (r *stubRBACRepo) DeleteRole(context.Context, string) error       { panic("unexpected") }
func (r *stubRBACRepo) CreatePermission(context.Context, *domain.Permission) error {
	panic("unexpected")
}
func (r *stubRBACRepo) GetPermission(context.Context, string) (*domain.Permission, error) {
	panic("unexpected")
}
func (r *stubRBACRepo) ListPermissionsByIDs(context.Context, []string) ([]domain.Permission, error) {
	panic("unexpected")
}
func (r *stubRBACRepo) ListPermissions(_ context.Context, _ string, offset, limit int) ([]domain.Permission, int64, error) {
	rows := append([]domain.Permission(nil), r.permissionsPage...)
	total := int64(len(rows))
	if limit >= 0 {
		rows = stubPage(rows, offset, limit)
	}
	return rows, total, nil
}
func (r *stubRBACRepo) DeletePermission(context.Context, string) error { panic("unexpected") }
func (r *stubRBACRepo) GetBinding(context.Context, string) (*domain.RoleBinding, error) {
	panic("unexpected")
}
func (r *stubRBACRepo) ListBindings(_ context.Context, userID string, scope datascope.Scope) ([]domain.RoleBinding, error) {
	r.bindingsScope = scope
	out := make([]domain.RoleBinding, 0, len(r.bindings))
	for _, b := range r.bindings {
		if userID != "" && b.UserID != userID {
			continue
		}
		if !scope.TenantWide && !scope.Covers(b.OrgID, b.Inherit) {
			continue
		}
		out = append(out, b)
	}
	return out, nil
}
func (r *stubRBACRepo) ListBindingsPage(_ context.Context, userID, roleID, _ string, scope datascope.Scope, offset, limit int) ([]domain.RoleBinding, int64, error) {
	r.bindingsPageScope = scope
	r.bindingsPageLimit = limit
	rows := make([]domain.RoleBinding, 0, len(r.bindingsPage))
	for _, b := range r.bindingsPage {
		if userID != "" && b.UserID != userID {
			continue
		}
		if roleID != "" && b.RoleID != roleID {
			continue
		}
		if !scope.TenantWide && !scope.Covers(b.OrgID, b.Inherit) {
			continue
		}
		rows = append(rows, b)
	}
	total := int64(len(rows))
	return stubPage(rows, offset, limit), total, nil
}
func (r *stubRBACRepo) DeleteBinding(context.Context, string) error { panic("unexpected") }
func (r *stubRBACRepo) CreateRoleExclusion(_ context.Context, e *domain.RoleExclusion) error {
	copyRow := *e
	r.exclusions = append(r.exclusions, copyRow)
	return nil
}
func (r *stubRBACRepo) ListRoleExclusions(_ context.Context, tenantID string) ([]domain.RoleExclusion, error) {
	out := make([]domain.RoleExclusion, 0, len(r.exclusions))
	for _, row := range r.exclusions {
		if row.TenantID == tenantID {
			out = append(out, row)
		}
	}
	return out, nil
}
func (r *stubRBACRepo) DeleteRoleExclusion(_ context.Context, id string) error {
	for i, row := range r.exclusions {
		if row.ID == id {
			r.exclusions = append(r.exclusions[:i], r.exclusions[i+1:]...)
			return nil
		}
	}
	return repository.ErrNotFound
}
func (r *stubRBACRepo) GrantPermission(context.Context, string, string, string) error {
	panic("unexpected")
}
func (r *stubRBACRepo) RevokePermission(context.Context, string, string, string) error {
	panic("unexpected")
}
func (r *stubRBACRepo) ListRolePermissions(_ context.Context, roleID string) ([]domain.RolePermission, error) {
	r.rolePermissionSingleCalls++
	rows := make([]domain.RolePermission, 0, len(r.rolePermissions))
	for _, rp := range r.rolePermissions {
		if rp.RoleID == roleID {
			rows = append(rows, rp)
		}
	}
	return rows, nil
}

func (r *stubRBACRepo) ListRolePermissionIDsByRoles(_ context.Context, roleIDs []string) (map[string][]string, error) {
	r.rolePermissionBatchCalls++
	want := make(map[string]bool, len(roleIDs))
	for _, id := range roleIDs {
		want[id] = true
	}
	out := make(map[string][]string, len(roleIDs))
	for _, rp := range r.rolePermissions {
		if want[rp.RoleID] {
			out[rp.RoleID] = append(out[rp.RoleID], rp.PermissionID)
		}
	}
	return out, nil
}

func stubPage[T any](rows []T, offset, limit int) []T {
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 || offset >= len(rows) {
		return []T{}
	}
	end := offset + limit
	if end > len(rows) {
		end = len(rows)
	}
	return rows[offset:end]
}

func (r *stubRBACRepo) SetRolePermissions(context.Context, string, string, []string, []string, func(context.Context, []string, []string) error) ([]string, int64, error) {
	panic("unexpected")
}

func bindingFixture(t *testing.T) (*service.RBACAdminService, *stubRBACRepo, *repository.MemoryUserRepository, *repository.MemoryOrgRepository) {
	t.Helper()
	rbac := newStubRBACRepo()
	users := repository.NewMemoryUserRepository()
	orgs := repository.NewMemoryOrgRepository()
	svc := service.NewRBACAdminService(rbac, users, orgs, testsupport.TenantWideScope{}, testsupport.NoopDelegationCatalog{})

	// 当前租户 t_1：user u1 / role r1 / org o1。
	ctx := context.Background()
	_ = users.Create(ctx, &domain.User{ID: "u1", TenantID: "t_1", Username: "u1"})
	_ = users.Create(ctx, &domain.User{ID: "u2", TenantID: "t_2", Username: "u2"}) // 跨租户
	rbac.roles["r1"] = &domain.Role{ID: "r1", TenantID: "t_1", Code: "role1", ScopeType: domain.ScopeOrganization}
	rbac.roles["r2"] = &domain.Role{ID: "r2", TenantID: "t_2", Code: "role2", ScopeType: domain.ScopeOrganization} // 跨租户
	_ = orgs.Create(ctx, &domain.Org{ID: "o1", TenantID: "t_1", Code: "org1", Path: "/o1"})
	_ = orgs.Create(ctx, &domain.Org{ID: "o2", TenantID: "t_2", Code: "org2", Path: "/o2"}) // 跨租户
	return svc, rbac, users, orgs
}

func bindingCtx() context.Context {
	return domain.WithUser(domain.WithTenant(context.Background(), "t_1"), "operator")
}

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

func TestCreateBindingRejectsMutuallyExclusiveRole(t *testing.T) {
	svc, rbac, _, _ := bindingFixture(t)
	rbac.roles["r3"] = &domain.Role{ID: "r3", TenantID: "t_1", Code: "auditor", ScopeType: domain.ScopeTenant}
	rbac.bindings = []domain.RoleBinding{{ID: "b1", TenantID: "t_1", UserID: "u1", RoleID: "r1"}}
	if _, err := svc.CreateRoleExclusion(bindingCtx(), "r3", "r1"); err != nil {
		t.Fatalf("create exclusion: %v", err)
	}
	_, err := svc.CreateBinding(bindingCtx(), service.BindingInput{UserID: "u1", RoleID: "r3"})
	if err == nil {
		t.Fatal("binding a mutually exclusive role must be rejected")
	}
	if len(rbac.created) != 0 {
		t.Fatalf("no binding should be created, got %d", len(rbac.created))
	}
}

func TestCreateRoleExclusionNormalizesAndGuardsTenant(t *testing.T) {
	svc, rbac, _, _ := bindingFixture(t)
	rbac.roles["r3"] = &domain.Role{ID: "r3", TenantID: "t_1", Code: "auditor"}
	row, err := svc.CreateRoleExclusion(bindingCtx(), "r3", "r1")
	if err != nil {
		t.Fatalf("create exclusion: %v", err)
	}
	if row.RoleAID != "r1" || row.RoleBID != "r3" {
		t.Fatalf("role pair must be normalized by ID, got %+v", row)
	}
	if _, err := svc.CreateRoleExclusion(bindingCtx(), "r1", "r1"); err == nil {
		t.Fatal("self-exclusion must be rejected")
	}
	if _, err := svc.CreateRoleExclusion(bindingCtx(), "r1", "r2"); !errors.Is(err, repository.ErrTenantMismatch) {
		t.Fatalf("cross-tenant exclusion must be rejected, got %v", err)
	}
}

func addBindingOrg(t *testing.T, orgs *repository.MemoryOrgRepository, id, path string) {
	t.Helper()
	if err := orgs.Create(context.Background(), &domain.Org{
		ID: id, TenantID: "t_1", Code: id, Path: path,
	}); err != nil {
		t.Fatalf("create org %s: %v", id, err)
	}
}

// TestCreateBindingAllowsSoDInDisjointOrganizations 固定写侧组织作用域规则：
// 互斥角色绑定在互不相交的组织时，没有任何单一作用域同时持有两者，允许写入。
func TestCreateBindingAllowsSoDInDisjointOrganizations(t *testing.T) {
	svc, rbac, _, orgs := bindingFixture(t)
	addBindingOrg(t, orgs, "o3", "/o3")
	rbac.roles["r1"] = &domain.Role{ID: "r1", TenantID: "t_1", Code: "admin", ScopeType: domain.ScopeOrganization}
	rbac.roles["r3"] = &domain.Role{ID: "r3", TenantID: "t_1", Code: "auditor", ScopeType: domain.ScopeOrganization}
	rbac.bindings = []domain.RoleBinding{{ID: "b1", TenantID: "t_1", UserID: "u1", RoleID: "r1", OrgID: "o1"}}
	if _, err := svc.CreateRoleExclusion(bindingCtx(), "r1", "r3"); err != nil {
		t.Fatalf("create exclusion: %v", err)
	}

	if _, err := svc.CreateBinding(bindingCtx(), service.BindingInput{UserID: "u1", RoleID: "r3", OrgID: "o3"}); err != nil {
		t.Fatalf("disjoint organization binding should succeed: %v", err)
	}
	if len(rbac.created) != 1 {
		t.Fatalf("expected one created binding, got %d", len(rbac.created))
	}
}

// TestCreateBindingRejectsSameOrganizationSoD 证明同一组织内的互斥仍然拒绝。
func TestCreateBindingRejectsSameOrganizationSoD(t *testing.T) {
	svc, rbac, _, _ := bindingFixture(t)
	rbac.roles["r1"] = &domain.Role{ID: "r1", TenantID: "t_1", Code: "admin", ScopeType: domain.ScopeOrganization}
	rbac.roles["r3"] = &domain.Role{ID: "r3", TenantID: "t_1", Code: "auditor", ScopeType: domain.ScopeOrganization}
	rbac.bindings = []domain.RoleBinding{{ID: "b1", TenantID: "t_1", UserID: "u1", RoleID: "r1", OrgID: "o1"}}
	if _, err := svc.CreateRoleExclusion(bindingCtx(), "r1", "r3"); err != nil {
		t.Fatalf("create exclusion: %v", err)
	}

	if _, err := svc.CreateBinding(bindingCtx(), service.BindingInput{UserID: "u1", RoleID: "r3", OrgID: "o1"}); err == nil {
		t.Fatal("same-organization mutually exclusive binding must be rejected")
	}
	if len(rbac.created) != 0 {
		t.Fatalf("no binding should be created, got %d", len(rbac.created))
	}
}

// TestCreateBindingRejectsSoDThroughInheritedRole 证明写侧展开兼容继承祖先：
// junior 继承 auditor，绑定 junior 与既有 admin 在同一作用域命中互斥。
func TestCreateBindingRejectsSoDThroughInheritedRole(t *testing.T) {
	svc, rbac, _, _ := bindingFixture(t)
	rbac.roles["r1"] = &domain.Role{ID: "r1", TenantID: "t_1", Code: "admin", ScopeType: domain.ScopeOrganization}
	rbac.roles["r3"] = &domain.Role{ID: "r3", TenantID: "t_1", Code: "auditor", ScopeType: domain.ScopeOrganization}
	rbac.roles["r4"] = &domain.Role{ID: "r4", TenantID: "t_1", Code: "junior", ParentID: "r3", ScopeType: domain.ScopeOrganization}
	rbac.bindings = []domain.RoleBinding{{ID: "b1", TenantID: "t_1", UserID: "u1", RoleID: "r1", OrgID: "o1"}}
	if _, err := svc.CreateRoleExclusion(bindingCtx(), "r1", "r3"); err != nil {
		t.Fatalf("create exclusion: %v", err)
	}

	if _, err := svc.CreateBinding(bindingCtx(), service.BindingInput{UserID: "u1", RoleID: "r4", OrgID: "o1"}); err == nil {
		t.Fatal("binding a role that inherits an excluded role must be rejected")
	}
	if len(rbac.created) != 0 {
		t.Fatalf("no binding should be created, got %d", len(rbac.created))
	}
}

// TestCreateBindingRejectsSoDWhenInheritedScopeOverlaps 证明组织继承造成的
// 作用域重叠按运行时口径拒绝；不继承的父子组织则互不重叠。
func TestCreateBindingRejectsSoDWhenInheritedScopeOverlaps(t *testing.T) {
	svc, rbac, _, orgs := bindingFixture(t)
	addBindingOrg(t, orgs, "o3", "/o1/o3")
	rbac.roles["r1"] = &domain.Role{ID: "r1", TenantID: "t_1", Code: "admin", ScopeType: domain.ScopeOrganization}
	rbac.roles["r3"] = &domain.Role{ID: "r3", TenantID: "t_1", Code: "auditor", ScopeType: domain.ScopeOrganization}
	if _, err := svc.CreateRoleExclusion(bindingCtx(), "r1", "r3"); err != nil {
		t.Fatalf("create exclusion: %v", err)
	}

	// 既有 admin 绑在父组织且继承：子组织 o3 同时生效 admin 与新 auditor。
	rbac.bindings = []domain.RoleBinding{{ID: "b1", TenantID: "t_1", UserID: "u1", RoleID: "r1", OrgID: "o1", Inherit: true}}
	if _, err := svc.CreateBinding(bindingCtx(), service.BindingInput{UserID: "u1", RoleID: "r3", OrgID: "o3"}); err == nil {
		t.Fatal("inheriting parent binding overlaps child organization and must conflict")
	}

	// 既有 admin 只绑在父组织本身：与子组织 o3 没有共同作用域。
	rbac.bindings = []domain.RoleBinding{{ID: "b1", TenantID: "t_1", UserID: "u1", RoleID: "r1", OrgID: "o1"}}
	if _, err := svc.CreateBinding(bindingCtx(), service.BindingInput{UserID: "u1", RoleID: "r3", OrgID: "o3"}); err != nil {
		t.Fatalf("non-inheriting parent binding must not conflict with child organization: %v", err)
	}
}

// TestCreateBindingRejectsTenantSoDConflictWithOrgBinding 证明租户级绑定作用于
// 所有组织作用域，因此与任何组织上的互斥角色都冲突。
func TestCreateBindingRejectsTenantSoDConflictWithOrgBinding(t *testing.T) {
	svc, rbac, _, _ := bindingFixture(t)
	rbac.roles["r1"] = &domain.Role{ID: "r1", TenantID: "t_1", Code: "admin", ScopeType: domain.ScopeTenant}
	rbac.roles["r3"] = &domain.Role{ID: "r3", TenantID: "t_1", Code: "auditor", ScopeType: domain.ScopeOrganization}
	rbac.bindings = []domain.RoleBinding{{ID: "b1", TenantID: "t_1", UserID: "u1", RoleID: "r1"}}
	if _, err := svc.CreateRoleExclusion(bindingCtx(), "r1", "r3"); err != nil {
		t.Fatalf("create exclusion: %v", err)
	}

	if _, err := svc.CreateBinding(bindingCtx(), service.BindingInput{UserID: "u1", RoleID: "r3", OrgID: "o1"}); err == nil {
		t.Fatal("tenant-level role conflicts with organization role in that scope")
	}
}

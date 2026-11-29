package repository_test

import (
	"context"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/rbac"
)

// 在已执行 migrations/*/000001~000006 的测试库上验证 RBAC 生产存储与组织继承。
func TestGormPolicyStoreIntegration(t *testing.T) {
	dsn := os.Getenv("TEST_PG_DSN")
	if dsn == "" {
		t.Skip("TEST_PG_DSN not set")
	}
	driver := os.Getenv("TEST_DB_DRIVER")
	if driver == "" {
		driver = "postgres"
	}
	gdb, err := db.Open(driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	if !gdb.Migrator().HasTable(&domain.RolePermission{}) {
		t.Fatal("test database has no role_permissions table; run migrations 000001~000006 first")
	}
	// 只清理本用例租户，避免误删测试库中其他租户并触发外键约束。
	for _, table := range []string{"role_permissions", "role_bindings", "permissions", "roles", "user_orgs", "users", "orgs"} {
		if err := gdb.Exec("DELETE FROM "+table+" WHERE tenant_id = ?", "t_rbac").Error; err != nil {
			t.Fatalf("clean %s: %v", table, err)
		}
	}
	if err := gdb.Exec("DELETE FROM tenants WHERE id = ?", "t_rbac").Error; err != nil {
		t.Fatalf("clean tenants: %v", err)
	}

	now := time.Now().UTC()
	tenant := &domain.Tenant{
		ID: "t_rbac", Code: "rbac", Name: "RBAC Test", Status: "active",
		AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}", PolicyVersion: 1, CreatedAt: now, UpdatedAt: now,
	}
	if err := gdb.Create(tenant).Error; err != nil {
		t.Fatal(err)
	}
	orgs := []*domain.Org{
		{ID: "org_root", TenantID: tenant.ID, Code: "root", Name: "Root", Path: "/root", Status: "active"},
		{ID: "org_child", TenantID: tenant.ID, Code: "child", Name: "Child", Path: "/root/child", Status: "active"},
		{ID: "org_other", TenantID: tenant.ID, Code: "other", Name: "Other", Path: "/root/other", Status: "active"},
	}
	for _, org := range orgs {
		if err := gdb.Create(org).Error; err != nil {
			t.Fatal(err)
		}
	}
	user := &domain.User{
		ID: "u_rbac", TenantID: tenant.ID, Username: "rbac_user", Phone: "13900000001",
		PasswordHash: "hash", DisplayName: "RBAC User", Status: "active", CreatedAt: now, UpdatedAt: now,
	}
	if err := gdb.Create(user).Error; err != nil {
		t.Fatal(err)
	}
	roles := []*domain.Role{
		{ID: "role_parent", TenantID: tenant.ID, Code: "admin", Name: "Admin"},
		{ID: "role_child", TenantID: tenant.ID, Code: "viewer", Name: "Viewer", ParentID: "role_parent"},
	}
	for _, role := range roles {
		if err := gdb.Create(role).Error; err != nil {
			t.Fatal(err)
		}
	}
	perms := []*domain.Permission{
		{ID: "perm_users", TenantID: tenant.ID, Code: "users.get", Resource: "/api/v1/users/*", Action: "get"},
		{ID: "perm_orgs", TenantID: tenant.ID, Code: "orgs.get", Resource: "/api/v1/orgs/*", Action: "get"},
	}
	for _, perm := range perms {
		if err := gdb.Create(perm).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, link := range []*domain.RolePermission{
		{TenantID: tenant.ID, RoleID: "role_child", PermissionID: "perm_users", CreatedAt: now},
		{TenantID: tenant.ID, RoleID: "role_parent", PermissionID: "perm_orgs", CreatedAt: now},
	} {
		if err := gdb.Create(link).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := gdb.Create(&domain.RoleBinding{
		ID: "rb1", TenantID: tenant.ID, OrgID: "org_root", UserID: user.ID, RoleID: "role_child", Inherit: true, CreatedAt: now,
	}).Error; err != nil {
		t.Fatal(err)
	}

	ctx := domain.WithTenant(context.Background(), tenant.ID)
	store := db.New(gdb)
	ps := repository.NewGormPolicyStore(store)

	policies, err := ps.LoadPolicies(ctx, tenant.ID)
	if err != nil || len(policies) != 2 {
		t.Fatalf("policies = %+v, err = %v", policies, err)
	}
	sort.Slice(policies, func(i, j int) bool { return policies[i].Role < policies[j].Role })
	if policies[0].Role != "admin" || policies[1].Role != "viewer" {
		t.Fatalf("role codes = %+v", policies)
	}
	bindings, err := ps.LoadRoleBindings(ctx, tenant.ID)
	if err != nil || len(bindings) != 1 || bindings[0].Subject != user.ID || bindings[0].Role != "viewer" || !bindings[0].Inherit {
		t.Fatalf("bindings = %+v, err = %v", bindings, err)
	}
	paths, err := ps.LoadOrgPaths(ctx, tenant.ID)
	if err != nil || paths["org_child"] != "/root/child" {
		t.Fatalf("paths = %v, err = %v", paths, err)
	}
	hierarchy, err := ps.LoadRoleHierarchy(ctx, tenant.ID)
	if err != nil || hierarchy["viewer"] != "admin" {
		t.Fatalf("hierarchy = %v, err = %v", hierarchy, err)
	}
	otherCtx := domain.WithTenant(context.Background(), "t_other")
	otherPolicies, err := ps.LoadPolicies(otherCtx, "t_other")
	if err != nil || len(otherPolicies) != 0 {
		t.Fatalf("cross-tenant policies = %+v, err = %v", otherPolicies, err)
	}

	enforcer := rbac.New(ps)
	allowed, err := enforcer.CheckInOrg(ctx, tenant.ID, user.ID, "org_child", "/api/v1/users/123", "get")
	if err != nil || !allowed {
		t.Fatalf("inherited permission denied: allowed = %v, err = %v", allowed, err)
	}
	allowed, err = enforcer.CheckInOrg(ctx, tenant.ID, user.ID, "org_child", "/api/v1/orgs/123", "get")
	if err != nil || !allowed {
		t.Fatalf("role hierarchy permission denied: allowed = %v, err = %v", allowed, err)
	}
	allowed, err = enforcer.CheckInOrg(ctx, tenant.ID, user.ID, "org_other", "/api/v1/users/123", "post")
	if err != nil || allowed {
		t.Fatalf("unexpected permission granted: allowed = %v, err = %v", allowed, err)
	}
}

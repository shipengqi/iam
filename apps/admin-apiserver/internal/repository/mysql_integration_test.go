package repository_test

import (
	"context"
	"errors"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/packages/go/platform/membership"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository/orgpath"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// 设置 TEST_MYSQL_DSN（指向已执行过 migrations/mysql 的测试库）时执行真实 MySQL CRUD 验证。
// 例：TEST_MYSQL_DSN='root:iam_dev@tcp(127.0.0.1:3306)/iam_crudtest?parseTime=true'
func TestMySQLRepositoryCRUD(t *testing.T) {
	dsn := os.Getenv("TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("TEST_MYSQL_DSN not set")
	}
	gdb, err := db.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	// 确保库结构存在（迁移脚本已执行），否则直接报错。
	if !gdb.Migrator().HasTable(&domain.Tenant{}) {
		t.Fatal("test database has no tables; run migrations/mysql first")
	}
	// users.primary_membership_id 与 user_orgs.user_id 构成循环引用，先断开主成员指针。
	if err := gdb.Exec("UPDATE users SET primary_membership_id = NULL").Error; err != nil {
		t.Fatalf("clear primary membership: %v", err)
	}
	for _, table := range []string{"user_orgs", "users", "orgs", "tenants"} {
		if err := gdb.Exec("DELETE FROM " + table).Error; err != nil {
			t.Fatalf("clean %s: %v", table, err)
		}
	}

	store := db.New(gdb)
	tenantRepo := repository.NewGormTenantRepository(store)
	orgRepo := repository.NewGormOrgRepository(store)
	userRepo := repository.NewGormUserRepository(store)
	ctx := context.Background()

	// --- Tenant CRUD ---
	tenant := &domain.Tenant{
		ID: "t_mysql_1", Code: "mysql-code", Name: "MySQL Tenant", Status: "active",
		AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}", PolicyVersion: 1,
	}
	if err := tenantRepo.Create(ctx, tenant); err != nil {
		t.Fatalf("tenant create: %v", err)
	}
	gotTenant, err := tenantRepo.GetByID(ctx, tenant.ID)
	if err != nil || gotTenant.Code != tenant.Code {
		t.Fatalf("tenant get by id: %+v, %v", gotTenant, err)
	}
	gotTenant, err = tenantRepo.GetByCode(ctx, tenant.Code)
	if err != nil || gotTenant.ID != tenant.ID {
		t.Fatalf("tenant get by code: %+v, %v", gotTenant, err)
	}
	exists, err := tenantRepo.ExistsByCode(ctx, tenant.Code)
	if err != nil || !exists {
		t.Fatalf("tenant exists: %v, %v", exists, err)
	}
	list, err := tenantRepo.List(ctx, 0, 10)
	if err != nil || len(list) != 1 {
		t.Fatalf("tenant list: %d, %v", len(list), err)
	}
	gotTenant.Name = "MySQL Tenant Updated"
	if err := tenantRepo.Update(ctx, gotTenant); err != nil {
		t.Fatal(err)
	}
	gotTenant, _ = tenantRepo.GetByID(ctx, tenant.ID)
	if gotTenant.Name != "MySQL Tenant Updated" || gotTenant.PolicyVersion != 1 {
		t.Fatalf("tenant update result: %+v", gotTenant)
	}

	// --- Org CRUD / 物化路径 ---
	tenantCtx := domain.WithTenant(ctx, tenant.ID)
	root := &domain.Org{ID: "org_root", TenantID: tenant.ID, Path: orgpath.RootPath("org_root"), Name: "Root", Code: "root", Status: "active"}
	child := &domain.Org{ID: "org_child", TenantID: tenant.ID, Path: orgpath.ChildPath(root.Path, "org_child"), ParentID: root.ID, Name: "Child", Code: "child", Status: "active"}
	for _, org := range []*domain.Org{root, child} {
		if err := orgRepo.Create(tenantCtx, org); err != nil {
			t.Fatalf("org create %s: %v", org.ID, err)
		}
	}
	gotOrg, err := orgRepo.GetByID(tenantCtx, child.ID)
	if err != nil || gotOrg.Path != child.Path {
		t.Fatalf("org get by id: %+v, %v", gotOrg, err)
	}
	gotOrg, err = orgRepo.GetByPath(tenantCtx, child.Path)
	if err != nil || gotOrg.ID != child.ID {
		t.Fatalf("org get by path: %+v, %v", gotOrg, err)
	}
	desc, err := orgRepo.ListDescendants(tenantCtx, root.Path)
	if err != nil || len(desc) != 2 {
		t.Fatalf("org descendants: %d, %v", len(desc), err)
	}
	children, err := orgRepo.CountChildren(tenantCtx, root.Path)
	if err != nil || children != 1 {
		t.Fatalf("org count children: %d, %v", children, err)
	}
	orgs, err := orgRepo.ListByTenant(tenantCtx, "", 0, 10)
	if err != nil || len(orgs) != 2 {
		t.Fatalf("org list: %d, %v", len(orgs), err)
	}

	// --- User CRUD / 组织关联 ---
	user := &domain.User{
		ID: "u_mysql_1", TenantID: tenant.ID, Username: "mysqluser",
		Phone: "13800000001", Email: "mysql@example.com", PasswordHash: "dummy",
		DisplayName: "MySQL User", Status: "active",
	}
	if err := userRepo.Create(tenantCtx, user); err != nil {
		t.Fatalf("user create: %v", err)
	}
	for name, fn := range map[string]func() (*domain.User, error){
		"id":       func() (*domain.User, error) { return userRepo.GetByID(tenantCtx, user.ID) },
		"phone":    func() (*domain.User, error) { return userRepo.GetByPhone(tenantCtx, user.Phone) },
		"email":    func() (*domain.User, error) { return userRepo.GetByEmail(tenantCtx, user.Email) },
		"username": func() (*domain.User, error) { return userRepo.GetByUsername(tenantCtx, user.Username) },
	} {
		got, err := fn()
		if err != nil || got.ID != user.ID {
			t.Fatalf("user get by %s: %+v, %v", name, got, err)
		}
	}
	users, err := userRepo.List(tenantCtx, 0, 10)
	if err != nil || len(users) != 1 {
		t.Fatalf("user list: %d, %v", len(users), err)
	}
	count, err := orgRepo.CountUsers(tenantCtx, child.ID)
	if err != nil || count != 0 {
		t.Fatalf("org count users before bind: %d, %v", count, err)
	}
	if err := membership.New(store).Replace(tenantCtx, user.ID, []domain.UserOrg{{
		TenantID: tenant.ID, UserID: user.ID, OrgID: child.ID, IsPrimary: true,
	}}); err != nil {
		t.Fatalf("user set orgs: %v", err)
	}
	bindings, err := membership.New(store).List(tenantCtx, user.ID, false)
	if err != nil || len(bindings) != 1 || bindings[0].OrgID != child.ID || !bindings[0].IsPrimary {
		t.Fatalf("user get orgs: %+v, %v", bindings, err)
	}
	orgUsers, err := repository.NewGormMemberRepository(store).ListScoped(tenantCtx, datascope.Scope{TenantID: tenant.ID, TenantWide: true}, child.ID, "", "", 0, 10)
	if err != nil || len(orgUsers) != 1 {
		t.Fatalf("user list by org: %d, %v", len(orgUsers), err)
	}
	count, err = orgRepo.CountUsers(tenantCtx, child.ID)
	if err != nil || count != 1 {
		t.Fatalf("org count users after bind: %d, %v", count, err)
	}

	// --- 租户隔离 ---
	otherCtx := domain.WithTenant(ctx, "t_mysql_other")
	if _, err := userRepo.GetByID(otherCtx, user.ID); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("cross-tenant user read should be denied: %v", err)
	}
	if _, err := orgRepo.GetByID(otherCtx, child.ID); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("cross-tenant org read should be denied: %v", err)
	}

	// --- 更新 / 软删除 / 路径重写 ---
	// 前面的组织绑定会递增版本，写前用仓储中的权威版本刷新，避免测试夹具持有陈旧 version。
	freshUser, err := userRepo.GetByID(tenantCtx, user.ID)
	if err != nil {
		t.Fatalf("reload user before update: %v", err)
	}
	user.Version = freshUser.Version
	user.DisplayName = "Updated"
	user.Status = "suspended"
	if err := userRepo.Update(tenantCtx, user); err != nil {
		t.Fatalf("user update: %v", err)
	}
	updated, _ := userRepo.GetByID(tenantCtx, user.ID)
	if updated.DisplayName != "Updated" || updated.Status != "suspended" {
		t.Fatalf("user update result: %+v", updated)
	}
	newRootPath := orgpath.RootPath("org_root_moved")
	if err := orgRepo.RewritePaths(tenantCtx, root.Path, newRootPath); err != nil {
		t.Fatalf("org rewrite paths: %v", err)
	}
	moved, err := orgRepo.GetByID(tenantCtx, child.ID)
	if err != nil || moved.Path != orgpath.ChildPath(newRootPath, child.ID) {
		t.Fatalf("org moved path: %+v, %v", moved, err)
	}
	if err := userRepo.Delete(tenantCtx, user.ID); err != nil {
		t.Fatalf("user delete: %v", err)
	}
	if _, err := userRepo.GetByID(tenantCtx, user.ID); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("soft-deleted user should not be readable: %v", err)
	}
	if err := orgRepo.Delete(tenantCtx, child.ID); err != nil {
		t.Fatalf("org delete: %v", err)
	}
	if _, err := orgRepo.GetByID(tenantCtx, child.ID); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("deleted org should not be readable: %v", err)
	}
	if err := tenantRepo.Delete(ctx, tenant.ID); err != nil {
		t.Fatalf("tenant delete: %v", err)
	}
	if _, err := tenantRepo.GetByID(ctx, tenant.ID); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("deleted tenant should not be readable: %v", err)
	}

	// 确保时间字段被 MySQL 正确解析（parseTime）。
	if time.Since(gotTenant.CreatedAt) > 24*time.Hour {
		t.Fatalf("unexpected created_at: %v", gotTenant.CreatedAt)
	}
}

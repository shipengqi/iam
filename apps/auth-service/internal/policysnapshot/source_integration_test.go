package policysnapshot_test

import (
	"context"
	"errors"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/policysnapshot"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// TestGormSourceEndToEndEnforce 在真实 DB 上验证完整链路：
// admin 写入的策略（u_rbac→viewer→/api/v1/users/*:get）由 auth 侧 GormSource
// 加载进 rbac.Enforcer，Check 得出允许/拒绝结论。PG/MySQL 均可跑。
//
// 注意：MySQL 库可能没有 t_rbac 种子数据；此用例依赖既有 RBAC 夹具，
// 若目标库缺失则跳过（不伪造数据，避免掩盖种子缺问题）。
func TestGormSourceEndToEndEnforce(t *testing.T) {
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

	ctx := domain.WithTenant(context.Background(), "t_rbac")
	// 若种子不存在则跳过（MySQL 测试库可能未加载 RBAC 夹具）。
	var count int64
	if err := gdb.WithContext(ctx).Table("role_bindings").Where("tenant_id = ?", "t_rbac").Count(&count).Error; err != nil {
		t.Fatalf("probe role_bindings: %v", err)
	}
	if count == 0 {
		t.Skip("t_rbac seed data absent in target DB")
	}

	snap := policysnapshot.NewWithStore(policysnapshot.NewGormSource(db.New(gdb)), 30*time.Second)

	// 角色全集必须包含 org 级绑定（u_rbac 的 viewer 绑定带 org_root）。
	// 这正是此前 RolesForSubject 走租户级 Casbin 会漏掉的场景。
	roles, err := snap.RolesFor(ctx, "t_rbac", "u_rbac")
	if err != nil {
		t.Fatalf("roles from snapshot: %v", err)
	}
	if len(roles) != 1 || roles[0] != "viewer" {
		t.Fatalf("roles = %v, want [viewer] (org-level binding included)", roles)
	}

	// 绑定带 org_root 作用域，需传对应 orgID（admin 侧由 requestOrgID 从请求解析）。
	allowed, err := snap.Check(ctx, "t_rbac", "u_rbac", "org_root", "/api/v1/users/u1", "get", nil)
	if err != nil {
		t.Fatalf("check users get: %v", err)
	}
	if !allowed {
		t.Fatal("viewer role should allow GET /api/v1/users/*")
	}

	// 所有已有策略都只授予 get，delete 必须默认拒绝。
	allowed, err = snap.Check(ctx, "t_rbac", "u_rbac", "org_root", "/api/v1/users/u1", "delete", nil)
	if err != nil {
		t.Fatalf("check users delete: %v", err)
	}
	if allowed {
		t.Fatal("no policy grants delete; default-deny must reject")
	}
}

// TestGormSourceTenantMismatch 证明快照键不能覆盖 ctx 租户。
func TestGormSourceTenantMismatch(t *testing.T) {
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

	ctx := domain.WithTenant(context.Background(), "t_rbac")
	snap := policysnapshot.NewWithStore(policysnapshot.NewGormSource(db.New(gdb)), 30*time.Second)
	// 声明租户与 ctx 不一致：Enforcer 的 LoadPolicies 会因 checkTenant 失败而 fail-closed。
	_, err = snap.Check(ctx, "t_other", "u_rbac", "", "/api/v1/users/x", "get", nil)
	if !isUnavailable(err) {
		t.Fatalf("tenant mismatch must fail closed, got %v", err)
	}
}

// TestGormVersionSourceReadsPolicyVersion 真库验证版本读取源能跟上 admin 侧
// 的 policy_version 递增——这是定时对账有效的前提。
func TestGormVersionSourceReadsPolicyVersion(t *testing.T) {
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
	source := policysnapshot.NewGormVersionSource(db.New(gdb))
	ctx := domain.WithSystemCall(context.Background())

	ids, err := source.ListTenants(ctx)
	if err != nil || len(ids) == 0 {
		t.Fatalf("list tenants = %v / %v", ids, err)
	}
	// 真库至少有一个租户；读取其 version 必须为正数（归一化基线 1）。
	var found bool
	for _, id := range ids {
		v, err := source.LoadVersion(ctx, id)
		if err != nil {
			t.Fatalf("load version %s: %v", id, err)
		}
		if v > 0 {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("no tenant with positive policy_version")
	}
}

// TestGormVersionSourceDistinguishesGoneTenant 真库验证版本源不再把软删除/
// 不存在的租户折叠成 version=0：那会让对账陷入重载失败的死循环（AUTH-14）。
func TestGormVersionSourceDistinguishesGoneTenant(t *testing.T) {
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

	stamp := strconv.FormatInt(time.Now().UnixNano(), 10)
	tenantID := "t-auth14-" + stamp
	tenant := domain.Tenant{
		ID: tenantID, Code: "auth14-" + stamp, Name: "AUTH-14", Status: "active", PolicyVersion: 3,
		AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}",
	}
	if err := gdb.Create(&tenant).Error; err != nil {
		t.Fatalf("create tenant fixture: %v", err)
	}
	t.Cleanup(func() { _ = gdb.Unscoped().Delete(&domain.Tenant{}, "id = ?", tenantID).Error })

	source := policysnapshot.NewGormVersionSource(db.New(gdb))
	ctx := domain.WithSystemCall(context.Background())

	v, err := source.LoadVersion(ctx, tenantID)
	if err != nil || v != 3 {
		t.Fatalf("live tenant version = %d / %v, want 3", v, err)
	}

	// 软删除：deleted_at 置位，行仍存在，但已没有可对账的策略。
	if err := gdb.Delete(&domain.Tenant{}, "id = ?", tenantID).Error; err != nil {
		t.Fatalf("soft delete tenant: %v", err)
	}
	if _, err := source.LoadVersion(ctx, tenantID); !errors.Is(err, policysnapshot.ErrTenantGone) {
		t.Fatalf("soft-deleted tenant error = %v, want ErrTenantGone", err)
	}

	// 完全不存在的租户同样给 ErrTenantGone，而不是 0。
	if _, err := source.LoadVersion(ctx, tenantID+"-missing"); !errors.Is(err, policysnapshot.ErrTenantGone) {
		t.Fatalf("missing tenant error = %v, want ErrTenantGone", err)
	}
}

package repository_test

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// TestSoftDeletedBusinessKeyCanBeReused 验证 000014 部分唯一索引生效：
// 软删实体后同一业务键（role code / org code）可重新创建，且活跃行之间仍唯一。
// 在 000001 的全量 UNIQUE 下，第二次 Create 会撞 duplicate key 报 500。
// 依赖迁移 000014 已应用；PG/MySQL 由 TEST_DB_DRIVER 选择。
func TestSoftDeletedBusinessKeyCanBeReused(t *testing.T) {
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
	store := db.New(gdb)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tid := "t_sd_" + suffix
	sysCtx := domain.WithSystemCall(context.Background())
	tenantCtx := domain.WithTenant(context.Background(), tid)

	// 建租户（此操作本身也验证 tenants.code 部分唯一：软删后可同 code 重建）。
	auth, pw, login, err := domain.DefaultTenantConfig().ToJSON()
	if err != nil {
		t.Fatal(err)
	}
	tenantRepo := repository.NewGormTenantRepository(store)
	tenant := &domain.Tenant{ID: tid, Code: "sd-" + suffix, Name: "SoftDelete", Status: "active",
		StorageMode: "shared", AuthPolicy: auth, PasswordPolicy: pw, LoginPolicy: login,
		PolicyVersion: 1, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := tenantRepo.Create(sysCtx, tenant); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	defer func() {
		_ = gdb.WithContext(sysCtx).Exec(`DELETE FROM roles WHERE tenant_id = ?`, tid).Error
		_ = gdb.WithContext(sysCtx).Exec(`DELETE FROM orgs WHERE tenant_id = ?`, tid).Error
		_ = tenantRepo.Delete(tenantCtx, tid)
	}()

	// role：创建 → 软删 → 同 code 重建。
	rbacRepo := repository.NewGormRBACRepository(store)
	r1 := &domain.Role{TenantID: tid, Code: "viewer", Name: "Viewer"}
	if err := rbacRepo.CreateRole(tenantCtx, r1); err != nil {
		t.Fatalf("create role: %v", err)
	}
	if err := rbacRepo.DeleteRole(tenantCtx, r1.ID); err != nil {
		t.Fatalf("delete role: %v", err)
	}
	r2 := &domain.Role{TenantID: tid, Code: "viewer", Name: "Viewer again"}
	if err := rbacRepo.CreateRole(tenantCtx, r2); err != nil {
		t.Fatalf("recreate role after soft delete must succeed: %v", err)
	}
	// 活跃行之间仍唯一：再建同 code 必须失败。
	r3 := &domain.Role{TenantID: tid, Code: "viewer", Name: "Duplicate"}
	if err := rbacRepo.CreateRole(tenantCtx, r3); err == nil {
		t.Fatal("duplicate active role code must be rejected")
	}

	// org：创建 → 软删 → 同 code 重建。
	orgRepo := repository.NewGormOrgRepository(store)
	o1 := &domain.Org{ID: "o1_" + suffix, TenantID: tid, Code: "team", Name: "Team", Path: "/team"}
	if err := orgRepo.Create(tenantCtx, o1); err != nil {
		t.Fatalf("create org: %v", err)
	}
	if err := orgRepo.Delete(tenantCtx, o1.ID); err != nil {
		t.Fatalf("delete org: %v", err)
	}
	o2 := &domain.Org{ID: "o2_" + suffix, TenantID: tid, Code: "team", Name: "Team again", Path: "/team"}
	if err := orgRepo.Create(tenantCtx, o2); err != nil {
		t.Fatalf("recreate org after soft delete must succeed: %v", err)
	}

	// tenant：软删后同 code 重建。
	if err := tenantRepo.Delete(tenantCtx, tid); err != nil {
		t.Fatalf("delete tenant: %v", err)
	}
	t2 := &domain.Tenant{ID: "t_sd2_" + suffix, Code: tenant.Code, Name: "SoftDelete again",
		Status: "active", StorageMode: "shared", AuthPolicy: auth, PasswordPolicy: pw,
		LoginPolicy: login, PolicyVersion: 1, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := tenantRepo.Create(sysCtx, t2); err != nil {
		t.Fatalf("recreate tenant after soft delete must succeed: %v", err)
	}
	defer func() { _ = tenantRepo.Delete(domain.WithTenant(context.Background(), t2.ID), t2.ID) }()
}

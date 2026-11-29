package usecase_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// TestAdmissionEnforcesTenantRegion 是地域判定在真实 PG 上的端到端覆盖：
// 构造真实 GormTenantSource + Service，断言跨区 403、同区/无地域租户放行。
func TestAdmissionEnforcesTenantRegion(t *testing.T) {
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

	ctx := context.Background()
	authJSON, pwJSON, loginJSON, err := domain.DefaultTenantConfig().ToJSON()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	_ = gdb.Exec("DELETE FROM tenants WHERE id IN (?, ?)", "t_region_north", "t_region_any").Error
	defer func() { _ = gdb.Exec("DELETE FROM tenants WHERE id IN (?, ?)", "t_region_north", "t_region_any").Error }()
	for _, tenant := range []*domain.Tenant{
		{ID: "t_region_north", Code: "region-north", Name: "North", Region: "cn-north-1", Status: "active",
			AuthPolicy: authJSON, PasswordPolicy: pwJSON, LoginPolicy: loginJSON, PolicyVersion: 1, CreatedAt: now, UpdatedAt: now},
		{ID: "t_region_any", Code: "region-any", Name: "Any", Status: "active",
			AuthPolicy: authJSON, PasswordPolicy: pwJSON, LoginPolicy: loginJSON, PolicyVersion: 1, CreatedAt: now, UpdatedAt: now},
	} {
		if err := gdb.Create(tenant).Error; err != nil {
			t.Fatalf("create tenant: %v", err)
		}
	}

	north := tenantadmission.NewService(tenantadmission.NewGormTenantSource(db.New(gdb)), "cn-north-1", 0)
	if _, err := north.Admit(ctx, "t_region_north"); err != nil {
		t.Fatalf("matching region should load: %v", err)
	}
	south := tenantadmission.NewService(tenantadmission.NewGormTenantSource(db.New(gdb)), "cn-south-1", 0)
	_, err = south.Admit(ctx, "t_region_north")
	if apiErr, ok := err.(*response.APIError); !ok || apiErr.Code != response.CodeForbidden {
		t.Fatalf("cross-region should be forbidden, got %v", err)
	}
	// 未绑定地域的租户在任意集群均可读。
	if _, err := south.Admit(ctx, "t_region_any"); err != nil {
		t.Fatalf("region-less tenant should load anywhere: %v", err)
	}
}

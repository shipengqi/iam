package usecase_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// TestGetByIDsIsTenantScopedAndBatchReads 守住管理面批量读锁的存储层约束：
// 一次查询取回同租户的多个用户，其他租户与不存在的 id 都不出现在结果里。
// 若退化成逐 id GetByID，跨租户的 id 会各自失败，调用方就分不清「缺失」
// 与「不属于本租户」。
func TestGetByIDsIsTenantScopedAndBatchReads(t *testing.T) {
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
	now := time.Now().UTC()
	authJSON, pwJSON, loginJSON, err := domain.DefaultTenantConfig().ToJSON()
	if err != nil {
		t.Fatal(err)
	}
	tenants := []string{"t_batch_a", "t_batch_b"}
	users := []string{"u_batch_a1", "u_batch_a2", "u_batch_b1"}
	for _, id := range tenants {
		_ = gdb.Exec("DELETE FROM users WHERE tenant_id = ?", id).Error
		_ = gdb.Exec("DELETE FROM tenants WHERE id = ?", id).Error
	}
	defer func() {
		for _, id := range tenants {
			_ = gdb.Exec("DELETE FROM users WHERE tenant_id = ?", id).Error
			_ = gdb.Exec("DELETE FROM tenants WHERE id = ?", id).Error
		}
	}()
	for _, id := range tenants {
		tenant := &domain.Tenant{
			ID: id, Code: id, Name: id, Status: "active",
			AuthPolicy: authJSON, PasswordPolicy: pwJSON, LoginPolicy: loginJSON,
			PolicyVersion: 1, CreatedAt: now, UpdatedAt: now,
		}
		if err := gdb.Create(tenant).Error; err != nil {
			t.Fatalf("create tenant %s: %v", id, err)
		}
	}
	for i, id := range users {
		tenantID := "t_batch_a"
		if id == "u_batch_b1" {
			tenantID = "t_batch_b"
		}
		user := &domain.User{
			ID: id, TenantID: tenantID, Username: id,
			Email: id + "@example.com", PasswordHash: "hash",
			DisplayName: id, Status: "active", CreatedAt: now, UpdatedAt: now,
		}
		if err := gdb.Create(user).Error; err != nil {
			t.Fatalf("create user %d: %v", i, err)
		}
	}

	store := usecase.NewGormUserStore(db.New(gdb))
	tenantCtx := domain.WithTenant(ctx, "t_batch_a")
	got, err := store.GetByIDs(tenantCtx, []string{"u_batch_a1", "u_batch_a2", "u_batch_b1", "u_missing"})
	if err != nil {
		t.Fatalf("GetByIDs: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("batch read = %d users, want 2: %v", len(got), got)
	}
	for _, id := range []string{"u_batch_a1", "u_batch_a2"} {
		if got[id] == nil || got[id].TenantID != "t_batch_a" {
			t.Fatalf("missing same-tenant user %s: %+v", id, got[id])
		}
	}
	if got["u_batch_b1"] != nil {
		t.Fatal("batch read leaked another tenant's user")
	}

	empty, err := store.GetByIDs(tenantCtx, nil)
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty batch = %+v / %v", empty, err)
	}

	unbound, err := store.GetByIDs(ctx, []string{"u_batch_a1"})
	if err == nil || len(unbound) != 0 {
		t.Fatalf("tenant-less batch read must fail closed: %+v / %v", unbound, err)
	}
}

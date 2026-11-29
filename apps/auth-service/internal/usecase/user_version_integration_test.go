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

// TestUpdatePasswordHashIncrementsVersion 守住 auth-service 与 admin 共享 users 表
// 的版本语义：找回密码直接改 password_hash，不经过 admin 的 UserService，
// 若不递增 version，管理端读到的旧版本仍能通过 CAS，两次写的并发覆盖检测不到。
func TestUpdatePasswordHashIncrementsVersion(t *testing.T) {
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
	_ = gdb.Exec("DELETE FROM users WHERE id = ?", "u_pwversion_1").Error
	_ = gdb.Exec("DELETE FROM tenants WHERE id = ?", "t_pwversion_1").Error
	defer func() {
		_ = gdb.Exec("DELETE FROM users WHERE id = ?", "u_pwversion_1").Error
		_ = gdb.Exec("DELETE FROM tenants WHERE id = ?", "t_pwversion_1").Error
	}()
	tenant := &domain.Tenant{
		ID: "t_pwversion_1", Code: "pwversion", Name: "PW Version", Status: "active",
		AuthPolicy: authJSON, PasswordPolicy: pwJSON, LoginPolicy: loginJSON,
		PolicyVersion: 1, CreatedAt: now, UpdatedAt: now,
	}
	if err := gdb.Create(tenant).Error; err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	user := &domain.User{
		ID: "u_pwversion_1", TenantID: tenant.ID, Username: "pwversionuser",
		Phone: "13900000002", Email: "pwversion@example.com", PasswordHash: "oldhash",
		DisplayName: "PW User", Status: "active", CreatedAt: now, UpdatedAt: now,
	}
	if err := gdb.Create(user).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	if user.Version != 1 {
		t.Fatalf("create version = %d, want 1 (DEFAULT 1)", user.Version)
	}

	tenantCtx := domain.WithTenant(ctx, tenant.ID)
	store := usecase.NewGormUserStore(db.New(gdb))
	if err := store.UpdatePasswordHash(tenantCtx, tenant.ID, user.ID, "newhash"); err != nil {
		t.Fatalf("UpdatePasswordHash: %v", err)
	}
	got, err := store.GetByID(tenantCtx, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.PasswordHash != "newhash" {
		t.Fatalf("password_hash = %q, want newhash", got.PasswordHash)
	}
	if got.Version != user.Version+1 {
		t.Fatalf("version = %d, want %d", got.Version, user.Version+1)
	}
}

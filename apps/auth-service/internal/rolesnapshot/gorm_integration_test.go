package rolesnapshot_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/rolesnapshot"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// TestGormSourceLoadsTenantRoles 在真实 DB 上验证全租户角色映射：
// 自建 role + binding 夹具，断言加载出 code（非 role ID），软删角色被跳过，
// 且跨租户隔离。PG/MySQL 均可跑（TEST_DB_DRIVER=mysql 切换）。
func TestGormSourceLoadsTenantRoles(t *testing.T) {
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

	const tenantID = "t_snap_probe"
	now := time.Now().UTC()
	authJSON, pwJSON, loginJSON, err := domain.DefaultTenantConfig().ToJSON()
	if err != nil {
		t.Fatal(err)
	}
	// 清理可能残留的夹具（含软删角色），保证可重复运行。
	cleanup := func() {
		_ = gdb.Exec("DELETE FROM role_bindings WHERE tenant_id = ?", tenantID).Error
		_ = gdb.Exec("DELETE FROM roles WHERE tenant_id = ?", tenantID).Error
		_ = gdb.Exec("DELETE FROM users WHERE tenant_id = ?", tenantID).Error
		_ = gdb.Exec("DELETE FROM tenants WHERE id = ?", tenantID).Error
	}
	cleanup()
	defer cleanup()

	if err := gdb.Exec(`INSERT INTO tenants (id, code, name, status, auth_policy, password_policy, login_policy, policy_version, created_at, updated_at)
		VALUES (?, ?, ?, 'active', ?, ?, ?, 1, ?, ?)`, tenantID, "snap-probe", "快照探针", authJSON, pwJSON, loginJSON, now, now).Error; err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	if err := gdb.Exec(`INSERT INTO users (id, tenant_id, username, password_hash, status, created_at, updated_at)
		VALUES (?, ?, ?, ?, 'active', ?, ?)`, "u_snap", tenantID, "snap_user", "hash", now, now).Error; err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := gdb.Exec(`INSERT INTO roles (id, tenant_id, code, name, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)`, "rsnap_live", tenantID, "live_role", "Live", now, now).Error; err != nil {
		t.Fatalf("seed live role: %v", err)
	}
	if err := gdb.Exec(`INSERT INTO roles (id, tenant_id, code, name, created_at, updated_at, deleted_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, "rsnap_dead", tenantID, "dead_role", "Dead", now, now, now).Error; err != nil {
		t.Fatalf("seed deleted role: %v", err)
	}
	for _, roleID := range []string{"rsnap_live", "rsnap_dead"} {
		if err := gdb.Exec(`INSERT INTO role_bindings (id, tenant_id, user_id, role_id, created_at)
			VALUES (?, ?, ?, ?, ?)`, "rb_"+roleID, tenantID, "u_snap", roleID, now).Error; err != nil {
			t.Fatalf("seed binding: %v", err)
		}
	}

	source := rolesnapshot.NewGormSource(db.New(gdb))
	roles, err := source.LoadTenantRoles(context.Background(), tenantID)
	if err != nil {
		t.Fatalf("load tenant roles: %v", err)
	}
	got := roles["u_snap"]
	if len(got) != 1 || got[0] != "live_role" {
		t.Fatalf("roles = %v, want [live_role] (deleted role must be skipped)", got)
	}
	other, err := source.LoadTenantRoles(context.Background(), "t_roles_missing")
	if err != nil {
		t.Fatalf("load missing tenant: %v", err)
	}
	if len(other) != 0 {
		t.Fatalf("missing tenant roles = %v, want empty", other)
	}
}

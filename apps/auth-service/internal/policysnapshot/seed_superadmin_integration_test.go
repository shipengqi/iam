package policysnapshot_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/policysnapshot"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// TestSeededOrgScopedSuperadminIsVisible 验证启动种子写入的组织级 superadmin
// 绑定能被 auth-service 的策略快照读到。此前 DB 直读能拿到、RolesForSubject
// 拿不到；修复后两者统一走快照的 AllRolesForSubject，此场景必须可见。
// 依赖真库中已有的 t_rbac/u_rbac 夹具，缺失则跳过。
func TestSeededOrgScopedSuperadminIsVisible(t *testing.T) {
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
	// 临时把 u_rbac 绑到 superadmin 角色（组织级），测后恢复。
	var viewerRoleID, userID string
	if err := gdb.WithContext(ctx).Raw(`SELECT id FROM roles WHERE tenant_id='t_rbac' AND code='viewer' AND deleted_at IS NULL LIMIT 1`).Scan(&viewerRoleID).Error; err != nil {
		t.Fatal(err)
	}
	if viewerRoleID == "" {
		t.Skip("t_rbac seed absent")
	}
	userID = "u_rbac" // 真库 RBAC 夹具约定的 user_id（username 是 rbac_user）
	var ucount int64
	if err := gdb.WithContext(ctx).Model(&domain.User{}).Where("tenant_id = ? AND id = ?", "t_rbac", userID).Count(&ucount).Error; err != nil || ucount == 0 {
		t.Skip("u_rbac fixture absent")
	}
	// 在 t_rbac 下建 superadmin 角色 + 组织级绑定（若不存在）。
	var superID string
	if err := gdb.WithContext(ctx).Raw(`SELECT id FROM roles WHERE tenant_id='t_rbac' AND code='superadmin' AND deleted_at IS NULL LIMIT 1`).Scan(&superID).Error; err != nil {
		t.Fatal(err)
	}
	if superID == "" {
		superID = "rsnap_super"
		if err := gdb.WithContext(ctx).Exec(`INSERT INTO roles (id,tenant_id,code,name,created_at,updated_at) VALUES (?,?,'superadmin','Super',now(),now())`, superID, "t_rbac").Error; err != nil {
			t.Fatal(err)
		}
		defer gdb.WithContext(ctx).Exec(`DELETE FROM roles WHERE id=?`, superID)
	}
	var bindID string
	if err := gdb.WithContext(ctx).Raw(`SELECT id FROM role_bindings WHERE tenant_id='t_rbac' AND user_id=? AND role_id=? AND org_id='org_root'`, userID, superID).Scan(&bindID).Error; err != nil {
		t.Fatal(err)
	}
	if bindID == "" {
		bindID = "rsnap_super_bind"
		if err := gdb.WithContext(ctx).Exec(`INSERT INTO role_bindings (id,tenant_id,user_id,role_id,org_id,inherit,created_at) VALUES (?,?,?,?,'org_root',true,now())`, bindID, "t_rbac", userID, superID).Error; err != nil {
			t.Fatal(err)
		}
		defer gdb.WithContext(ctx).Exec(`DELETE FROM role_bindings WHERE id=?`, bindID)
	}

	snap := policysnapshot.NewWithStore(policysnapshot.NewGormSource(db.New(gdb)), 30*time.Second)
	roles, err := snap.RolesFor(ctx, "t_rbac", userID)
	if err != nil {
		t.Fatalf("roles: %v", err)
	}
	found := false
	for _, r := range roles {
		if r == "superadmin" {
			found = true
		}
	}
	if !found {
		t.Fatalf("org-scoped superadmin missing from roles = %v", roles)
	}
}

package policysnapshot_test

import (
	"context"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/policysnapshot"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// TestR20DenyAndSODFromDatabase 在真实迁移库上验证 R-20 的两条运行时语义：
// 显式 deny 覆盖 console:admin 的 allow；互斥角色命中后拒绝作用域内全部权限。
// 与内存单测不同，这里同时覆盖 permissions.effect 与 role_exclusions 的加载链路。
func TestR20DenyAndSODFromDatabase(t *testing.T) {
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
	t.Cleanup(func() { _ = sqlDB.Close() })

	tenantID := "t-r20-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	t.Cleanup(func() {
		for _, table := range []string{
			"role_exclusions", "role_bindings", "role_permissions", "permissions", "roles", "users",
		} {
			if err := gdb.Exec("DELETE FROM "+table+" WHERE tenant_id = ?", tenantID).Error; err != nil {
				t.Errorf("cleanup %s: %v", table, err)
			}
		}
		if err := gdb.Exec("DELETE FROM tenants WHERE id = ?", tenantID).Error; err != nil {
			t.Errorf("cleanup tenants: %v", err)
		}
	})

	ctx := domain.WithTenant(context.Background(), tenantID)
	rows := []any{
		&domain.Tenant{ID: tenantID, Code: tenantID, Name: "R20 verify", Status: "active",
			Domain: tenantID + ".test", AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}", PolicyVersion: 1},
		&domain.User{ID: tenantID + "_allow", TenantID: tenantID, Username: "allow", PasswordHash: "r20-test", Status: "active"},
		&domain.User{ID: tenantID + "_deny", TenantID: tenantID, Username: "deny", PasswordHash: "r20-test", Status: "active"},
		&domain.User{ID: tenantID + "_sod", TenantID: tenantID, Username: "sod", PasswordHash: "r20-test", Status: "active"},
		&domain.Role{ID: tenantID + "_admin", TenantID: tenantID, Code: "r20_admin", Name: "admin", ScopeType: domain.ScopeTenant},
		&domain.Role{ID: tenantID + "_deny", TenantID: tenantID, Code: "r20_deny", Name: "deny", ScopeType: domain.ScopeTenant},
		&domain.Role{ID: tenantID + "_sod", TenantID: tenantID, Code: "r20_sod", Name: "sod", ScopeType: domain.ScopeTenant},
		&domain.Permission{ID: tenantID + "_p_admin", TenantID: tenantID, Code: "console:admin", Resource: "*", Action: "*", Effect: "allow"},
		&domain.Permission{ID: tenantID + "_p_deny", TenantID: tenantID, Code: "r20:read", Resource: "r20", Action: "read", Effect: "deny"},
		&domain.RolePermission{TenantID: tenantID, RoleID: tenantID + "_admin", PermissionID: tenantID + "_p_admin"},
		&domain.RolePermission{TenantID: tenantID, RoleID: tenantID + "_deny", PermissionID: tenantID + "_p_deny"},
		&domain.RoleBinding{ID: tenantID + "_b_allow", TenantID: tenantID, UserID: tenantID + "_allow", RoleID: tenantID + "_admin", SourceType: domain.BindingTenant},
		&domain.RoleBinding{ID: tenantID + "_b_deny_1", TenantID: tenantID, UserID: tenantID + "_deny", RoleID: tenantID + "_admin", SourceType: domain.BindingTenant},
		&domain.RoleBinding{ID: tenantID + "_b_deny_2", TenantID: tenantID, UserID: tenantID + "_deny", RoleID: tenantID + "_deny", SourceType: domain.BindingTenant},
		&domain.RoleBinding{ID: tenantID + "_b_sod_1", TenantID: tenantID, UserID: tenantID + "_sod", RoleID: tenantID + "_admin", SourceType: domain.BindingTenant},
		&domain.RoleBinding{ID: tenantID + "_b_sod_2", TenantID: tenantID, UserID: tenantID + "_sod", RoleID: tenantID + "_sod", SourceType: domain.BindingTenant},
	}
	for _, row := range rows {
		if err := gdb.WithContext(ctx).Create(row).Error; err != nil {
			t.Fatalf("fixture %T: %v", row, err)
		}
	}
	roleA, roleB := tenantID+"_admin", tenantID+"_sod"
	if roleA > roleB {
		roleA, roleB = roleB, roleA
	}
	exclusion := &domain.RoleExclusion{ID: tenantID + "_x", TenantID: tenantID, RoleAID: roleA, RoleBID: roleB}
	if err := gdb.WithContext(ctx).Create(exclusion).Error; err != nil {
		t.Fatalf("fixture role exclusion: %v", err)
	}

	source := policysnapshot.NewGormSource(db.New(gdb))
	view, err := source.LoadSnapshot(ctx, tenantID)
	if err != nil {
		t.Fatalf("load snapshot: %v", err)
	}
	snap := policysnapshot.NewWithStore(source, 0)
	if len(view.Exclusions) != 1 || view.Exclusions[0].RoleA != "r20_admin" || view.Exclusions[0].RoleB != "r20_sod" {
		t.Fatalf("exclusions = %+v, want r20_admin/r20_sod", view.Exclusions)
	}

	cases := []struct {
		subject string
		want    bool
	}{
		{tenantID + "_allow", true},
		{tenantID + "_deny", false},
		{tenantID + "_sod", false},
	}
	for _, tc := range cases {
		got, err := snap.Check(ctx, tenantID, tc.subject, "", "r20:read", "read", nil)
		if err != nil {
			t.Fatalf("check %s: %v", tc.subject, err)
		}
		if got != tc.want {
			t.Fatalf("check %s = %v, want %v", tc.subject, got, tc.want)
		}
	}
}

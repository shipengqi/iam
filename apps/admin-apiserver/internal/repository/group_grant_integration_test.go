package repository_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// ADR-0004：组绑定的新增、撤销与组删除都必须递增权威策略版本，
// 且一次写只产生一次 policy outbox。
func TestGroupGrantWritesBumpPolicyVersionOnce(t *testing.T) {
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
	store := db.New(gdb)
	tenantID := "t_group_grant_int"
	ctx := domain.WithTenant(context.Background(), tenantID)
	cleanup := func() {
		_ = gdb.Exec(`DELETE FROM group_role_bindings WHERE tenant_id = ?`, tenantID).Error
		_ = gdb.Exec(`DELETE FROM scim_group_members WHERE group_id IN (SELECT id FROM scim_groups WHERE tenant_id = ?)`, tenantID).Error
		_ = gdb.Exec(`DELETE FROM scim_groups WHERE tenant_id = ?`, tenantID).Error
		_ = gdb.Exec(`DELETE FROM role_bindings WHERE role_id LIKE 'r_group_grant_int_%'`).Error
		_ = gdb.Exec(`DELETE FROM role_permissions WHERE role_id LIKE 'r_group_grant_int_%'`).Error
		_ = gdb.Exec(`DELETE FROM roles WHERE tenant_id = ?`, tenantID).Error
		_ = gdb.Exec(`DELETE FROM outbox_events WHERE tenant_id = ?`, tenantID).Error
		_ = gdb.Exec(`DELETE FROM tenants WHERE id = ?`, tenantID).Error
	}
	cleanup()
	defer cleanup()
	now := time.Now().UTC()
	if err := gdb.Create(&domain.Tenant{
		ID: tenantID, Code: "group_grant_int", Name: "Group Grant Integration", Status: "active",
		AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}", PolicyVersion: 1,
		CreatedAt: now, UpdatedAt: now,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.Create(&domain.Role{
		ID: "r_group_grant_int", TenantID: tenantID, Code: "reader", Name: "Reader",
		ScopeType: domain.ScopeTenant,
	}).Error; err != nil {
		t.Fatal(err)
	}
	groups := repository.NewGormSCIMGroupRepository(store)
	if err := groups.CreateWithMembers(ctx, &domain.SCIMGroup{
		ID: "g_group_grant_int", TenantID: tenantID, DisplayName: "Readers", Version: 1,
	}, nil); err != nil {
		t.Fatal(err)
	}
	grants := repository.NewGormGroupGrantRepository(store)
	binding := &domain.GroupRoleBinding{
		TenantID: tenantID, GroupID: "g_group_grant_int", RoleID: "r_group_grant_int",
	}
	if err := grants.Create(ctx, binding); err != nil {
		t.Fatalf("create binding: %v", err)
	}
	if binding.ID == "" {
		t.Fatal("binding id was not minted")
	}
	assertVersion := func(want int64) {
		t.Helper()
		var got domain.Tenant
		if err := gdb.First(&got, "id = ?", tenantID).Error; err != nil {
			t.Fatal(err)
		}
		if got.PolicyVersion != want {
			t.Fatalf("policy_version = %d, want %d", got.PolicyVersion, want)
		}
	}
	assertVersion(3) // create group + create binding

	// 重复的有效绑定必须失败，且不跳版本。
	if err := grants.Create(ctx, &domain.GroupRoleBinding{
		TenantID: tenantID, GroupID: binding.GroupID, RoleID: binding.RoleID,
	}); err == nil {
		t.Fatal("duplicate active binding must be rejected")
	}
	assertVersion(3)

	if err := grants.Revoke(ctx, binding.ID); err != nil {
		t.Fatalf("revoke binding: %v", err)
	}
	assertVersion(4)
	if err := grants.Revoke(ctx, binding.ID); err != repository.ErrNotFound {
		t.Fatalf("second revoke = %v, want ErrNotFound", err)
	}
	assertVersion(4)

	// 重建有效绑定后删除组：绑定必须一并软撤销，避免旧授权复活。
	second := &domain.GroupRoleBinding{TenantID: tenantID, GroupID: binding.GroupID, RoleID: binding.RoleID}
	if err := grants.Create(ctx, second); err != nil {
		t.Fatal(err)
	}
	assertVersion(5)
	group, err := groups.GetByID(ctx, binding.GroupID)
	if err != nil {
		t.Fatal(err)
	}
	if err := groups.DeleteVersion(ctx, group.ID, 0); err != nil {
		t.Fatal(err)
	}
	assertVersion(6)
	var stored domain.GroupRoleBinding
	if err := gdb.First(&stored, "id = ?", second.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.RevokedAt == nil {
		t.Fatal("group delete must soft-revoke group bindings")
	}

	var policyEvents int64
	if err := gdb.Table("outbox_events").
		Where("tenant_id = ? AND topic = ?", tenantID, "policy").Count(&policyEvents).Error; err != nil {
		t.Fatal(err)
	}
	if policyEvents != 5 {
		t.Fatalf("policy outbox events = %d, want 5", policyEvents)
	}
}

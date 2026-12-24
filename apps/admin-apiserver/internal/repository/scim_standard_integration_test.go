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

// 标准 SCIM 仓储在真实 PG/MySQL 上的隔离、嵌套组与版本递增验证。
func TestSCIMStandardRepositoryIntegration(t *testing.T) {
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
	tenantID := "t_scim_std_int"
	ctx := domain.WithTenant(context.Background(), tenantID)
	other := domain.WithTenant(context.Background(), "t_other_scim_std")

	userID := "u_scim_std_int"
	externalID := "ext-scim-std-int"
	cleanup := func() {
		_ = gdb.Exec(`DELETE FROM scim_group_members WHERE group_id LIKE 'g_scim_std_int_%'`).Error
		_ = gdb.Exec(`DELETE FROM scim_groups WHERE id LIKE 'g_scim_std_int_%'`).Error
		_ = gdb.Exec(`DELETE FROM scim_user_ext WHERE user_id = ?`, userID).Error
		_ = gdb.Exec(`DELETE FROM users WHERE id = ?`, userID).Error
		_ = gdb.Exec(`DELETE FROM tenants WHERE id = ?`, tenantID).Error
	}
	cleanup()
	defer cleanup()
	now := time.Now().UTC()
	tenant := domain.Tenant{
		ID: tenantID, Code: "scim_std_int", Name: "SCIM Std Integration", Status: "active",
		AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}", CreatedAt: now, UpdatedAt: now,
	}
	if err := gdb.Create(&tenant).Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.Exec(`INSERT INTO users (id,tenant_id,username,display_name,status,password_hash,created_at,updated_at)
		VALUES (?,?,?,?,?,?,?,?)`, userID, tenantID, "scim_std_int", "SCIM Std Int", "active", "hash", now, now).Error; err != nil {
		t.Fatal(err)
	}

	groups := repository.NewGormSCIMGroupRepository(store)
	exts := repository.NewGormSCIMUserExtRepository(store)
	parent := &domain.SCIMGroup{ID: "g_scim_std_int_parent", TenantID: tenantID, ExternalID: &externalID, DisplayName: "parent", Version: 1}
	child := &domain.SCIMGroup{ID: "g_scim_std_int_child", TenantID: tenantID, DisplayName: "child", Version: 1}
	if err := groups.CreateWithMembers(ctx, child, nil); err != nil {
		t.Fatalf("create child: %v", err)
	}
	if err := groups.CreateWithMembers(ctx, parent, []domain.SCIMGroupMember{
		{TenantID: tenantID, MemberID: userID, MemberType: "User"},
		{TenantID: tenantID, MemberID: child.ID, MemberType: "Group"},
	}); err != nil {
		t.Fatalf("create parent: %v", err)
	}
	// 重复 add 必须幂等。
	if err := groups.ApplyMemberChanges(ctx, parent.ID, []domain.MemberChange{
		{Kind: domain.MemberChangeAdd, Members: []domain.SCIMGroupMember{
			{TenantID: tenantID, MemberID: userID, MemberType: "User"},
		}},
	}, parent); err != nil {
		t.Fatalf("duplicate add: %v", err)
	}
	members, err := groups.ListMembers(ctx, parent.ID)
	if err != nil || len(members) != 2 {
		t.Fatalf("members: %+v %v", members, err)
	}
	found, err := groups.GetByExternalID(ctx, externalID)
	if err != nil || found.ID != parent.ID {
		t.Fatalf("get by externalId: %+v %v", found, err)
	}
	if _, err := groups.GetByID(other, parent.ID); err != repository.ErrNotFound {
		t.Fatalf("cross-tenant read: %v", err)
	}

	parent.DisplayName = "parent-renamed"
	if err := groups.UpdateWithMembers(ctx, parent, members); err != nil || parent.Version != 3 {
		t.Fatalf("update: %+v %v", parent, err)
	}
	reloaded, err := groups.GetByID(ctx, parent.ID)
	if err != nil || reloaded.DisplayName != "parent-renamed" || reloaded.Version != 3 {
		t.Fatalf("reload: %+v %v", reloaded, err)
	}
	if err := groups.ApplyMemberChanges(ctx, parent.ID, []domain.MemberChange{
		{Kind: domain.MemberChangeRemove, TargetID: userID},
	}, parent); err != nil {
		t.Fatalf("remove member: %v", err)
	}
	members, _ = groups.ListMembers(ctx, parent.ID)
	if len(members) != 1 || members[0].MemberType != "Group" {
		t.Fatalf("nested member after remove: %+v", members)
	}

	ext := &domain.SCIMUserExt{TenantID: tenantID, UserID: userID, ExternalID: &externalID}
	if err := exts.Save(ctx, ext); err != nil {
		t.Fatalf("save ext: %+v %v", ext, err)
	}
	if err := exts.Save(ctx, ext); err != nil {
		t.Fatalf("save ext again (upsert): %+v %v", ext, err)
	}
	gotExt, err := exts.GetByExternalID(ctx, externalID)
	if err != nil || gotExt.UserID != userID {
		t.Fatalf("get ext: %+v %v", gotExt, err)
	}
	if _, err := exts.GetByUserID(other, userID); err != repository.ErrNotFound {
		t.Fatalf("cross-tenant ext read: %v", err)
	}
	if err := exts.Delete(ctx, userID); err != nil {
		t.Fatalf("delete ext: %v", err)
	}
	if _, err := exts.GetByUserID(other, userID); err != repository.ErrNotFound {
		t.Fatalf("deleted ext cross-tenant: %v", err)
	}
	if _, err := exts.GetByUserID(ctx, userID); err != repository.ErrNotFound {
		t.Fatalf("deleted ext still visible: %v", err)
	}
	if err := groups.DeleteVersion(ctx, parent.ID, 0); err != nil {
		t.Fatalf("delete group: %v", err)
	}
	members, _ = groups.ListMembers(ctx, parent.ID)
	if len(members) != 0 {
		t.Fatalf("members not cleaned after delete: %+v", members)
	}
}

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

// ADR-0004：组成员变化必须递增权威策略版本；一次 HTTP 写只递增一次。
func TestSCIMGroupWritesBumpPolicyVersionOnce(t *testing.T) {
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
	tenantID := "t_scim_policy_int"
	ctx := domain.WithTenant(context.Background(), tenantID)
	cleanup := func() {
		_ = gdb.Exec(`DELETE FROM scim_group_members WHERE group_id IN (SELECT id FROM scim_groups WHERE tenant_id = ?)`, tenantID).Error
		_ = gdb.Exec(`DELETE FROM scim_groups WHERE tenant_id = ?`, tenantID).Error
		_ = gdb.Exec(`DELETE FROM outbox_events WHERE tenant_id = ?`, tenantID).Error
		_ = gdb.Exec(`DELETE FROM tenants WHERE id = ?`, tenantID).Error
	}
	cleanup()
	defer cleanup()
	now := time.Now().UTC()
	if err := gdb.Create(&domain.Tenant{
		ID: tenantID, Code: "scim_policy_int", Name: "SCIM Policy Integration", Status: "active",
		AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}", PolicyVersion: 1,
		CreatedAt: now, UpdatedAt: now,
	}).Error; err != nil {
		t.Fatal(err)
	}
	groups := repository.NewGormSCIMGroupRepository(store)
	group := &domain.SCIMGroup{ID: "g_scim_policy_int", TenantID: tenantID, DisplayName: "policy", Version: 1}
	if err := groups.CreateWithMembers(ctx, group, nil); err != nil {
		t.Fatalf("create: %v", err)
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
	assertVersion(2)

	// 一批 PATCH 含两个成员操作，只能产生一次权威版本变化。
	changes := []domain.MemberChange{
		{Kind: domain.MemberChangeAdd, Members: []domain.SCIMGroupMember{{TenantID: tenantID, MemberID: "u_add", MemberType: "User"}}},
		{Kind: domain.MemberChangeRemove, TargetID: "u_missing"},
	}
	reloaded, err := groups.GetByID(ctx, group.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := groups.ApplyMemberChanges(ctx, group.ID, changes, reloaded); err != nil {
		t.Fatalf("patch: %v", err)
	}
	assertVersion(3)

	var policyEvents int64
	if err := gdb.Table("outbox_events").
		Where("tenant_id = ? AND topic = ?", tenantID, "policy").Count(&policyEvents).Error; err != nil {
		t.Fatal(err)
	}
	if policyEvents != 2 {
		t.Fatalf("policy outbox events = %d, want 2 (create + patch)", policyEvents)
	}
}

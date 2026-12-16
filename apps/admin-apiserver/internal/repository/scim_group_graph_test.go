package repository_test

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
)

// ADMIN-25：同一批 PATCH 先删除/替换再校验环。存量脏数据里已存在经过本组的环时，
// 把构成环的旧成员替换掉必须成功，而不是被旧状态误判为环。
func TestSCIMApplyMemberChangesReplacesBeforeCycleCheck(t *testing.T) {
	ctx := domain.WithTenant(context.Background(), "t_scim_replace_cycle")
	groups := repository.NewMemorySCIMGroupRepository()
	first := &domain.SCIMGroup{ID: "g_replace_a", TenantID: "t_scim_replace_cycle", DisplayName: "a", Version: 1}
	second := &domain.SCIMGroup{ID: "g_replace_b", TenantID: "t_scim_replace_cycle", DisplayName: "b", Version: 1}
	if err := groups.Create(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := groups.Create(ctx, second); err != nil {
		t.Fatal(err)
	}
	// 用存储原语写入存量脏环 A → B → A，绕过生产写入口。
	if err := groups.AddMembers(ctx, first.ID, []domain.SCIMGroupMember{
		{TenantID: "t_scim_replace_cycle", MemberID: second.ID, MemberType: "Group"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := groups.AddMembers(ctx, second.ID, []domain.SCIMGroupMember{
		{TenantID: "t_scim_replace_cycle", MemberID: first.ID, MemberType: "Group"},
	}); err != nil {
		t.Fatal(err)
	}
	// 替换为空成员即移除构成环的旧边，最终图无环，必须允许。
	changes := []domain.MemberChange{{Kind: domain.MemberChangeReplace}}
	if err := groups.ApplyMemberChanges(ctx, first.ID, changes, first); err != nil {
		t.Fatalf("replace that removes the cycle must succeed: %v", err)
	}
	members, err := groups.ListMembers(ctx, first.ID)
	if err != nil || len(members) != 0 {
		t.Fatalf("first group members = %+v, %v", members, err)
	}
	if first.Version != 2 {
		t.Fatalf("version = %d, want 2", first.Version)
	}
}

// ADMIN-25：删除旧成员并新增合法成员时，环检测应基于变更后的图。
func TestSCIMApplyMemberChangesRemoveAndAddInSamePatch(t *testing.T) {
	ctx := domain.WithTenant(context.Background(), "t_scim_remove_add")
	groups := repository.NewMemorySCIMGroupRepository()
	first := &domain.SCIMGroup{ID: "g_remove_add_a", TenantID: "t_scim_remove_add", DisplayName: "a", Version: 1}
	second := &domain.SCIMGroup{ID: "g_remove_add_b", TenantID: "t_scim_remove_add", DisplayName: "b", Version: 1}
	third := &domain.SCIMGroup{ID: "g_remove_add_c", TenantID: "t_scim_remove_add", DisplayName: "c", Version: 1}
	for _, g := range []*domain.SCIMGroup{first, second, third} {
		if err := groups.Create(ctx, g); err != nil {
			t.Fatal(err)
		}
	}
	if err := groups.AddMembers(ctx, first.ID, []domain.SCIMGroupMember{
		{TenantID: "t_scim_remove_add", MemberID: second.ID, MemberType: "Group"},
	}); err != nil {
		t.Fatal(err)
	}
	changes := []domain.MemberChange{
		{Kind: domain.MemberChangeRemove, TargetID: second.ID},
		{Kind: domain.MemberChangeAdd, Members: []domain.SCIMGroupMember{
			{TenantID: "t_scim_remove_add", MemberID: third.ID, MemberType: "Group"},
		}},
	}
	if err := groups.ApplyMemberChanges(ctx, first.ID, changes, first); err != nil {
		t.Fatalf("remove+add must succeed: %v", err)
	}
	members, err := groups.ListMembers(ctx, first.ID)
	if err != nil || len(members) != 1 || members[0].MemberID != third.ID {
		t.Fatalf("members = %+v, %v; want only %s", members, err, third.ID)
	}
}

// 替换引入环时必须拒绝，且不能留下部分成员变更（内存 adapter 也要保持事务语义）。
func TestSCIMApplyMemberChangesRejectsReplacementCycleAndRollsBack(t *testing.T) {
	ctx := domain.WithTenant(context.Background(), "t_scim_replace_rollback")
	groups := repository.NewMemorySCIMGroupRepository()
	first := &domain.SCIMGroup{ID: "g_rollback_a", TenantID: "t_scim_replace_rollback", DisplayName: "a", Version: 1}
	second := &domain.SCIMGroup{ID: "g_rollback_b", TenantID: "t_scim_replace_rollback", DisplayName: "b", Version: 1}
	if err := groups.Create(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := groups.Create(ctx, second); err != nil {
		t.Fatal(err)
	}
	// A → B 已存在；把 B 替换为包含 A 的成员会形成 B → A → B。
	if err := groups.AddMembers(ctx, first.ID, []domain.SCIMGroupMember{
		{TenantID: "t_scim_replace_rollback", MemberID: second.ID, MemberType: "Group"},
	}); err != nil {
		t.Fatal(err)
	}
	changes := []domain.MemberChange{{Kind: domain.MemberChangeReplace, Members: []domain.SCIMGroupMember{
		{TenantID: "t_scim_replace_rollback", MemberID: first.ID, MemberType: "Group"},
	}}}
	if err := groups.ApplyMemberChanges(ctx, second.ID, changes, second); err == nil {
		t.Fatal("replacement that introduces a cycle must be rejected")
	}
	members, err := groups.ListMembers(ctx, second.ID)
	if err != nil || len(members) != 0 {
		t.Fatalf("rejected replacement left partial members: %+v, %v", members, err)
	}
	if second.Version != 1 {
		t.Fatalf("rejected replacement must not bump version: %d", second.Version)
	}
}

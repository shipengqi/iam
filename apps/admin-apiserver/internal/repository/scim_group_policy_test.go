package repository_test

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
)

// 成员删除必须限定在指定组内：否则从 A 组移除用户会连带撤销 B 组的授权来源。
func TestSCIMRemoveMembersIsScopedToGroup(t *testing.T) {
	ctx := domain.WithTenant(context.Background(), "t_scim_scope")
	groups := repository.NewMemorySCIMGroupRepository()
	first := &domain.SCIMGroup{ID: "g_scope_a", TenantID: "t_scim_scope", DisplayName: "a", Version: 1}
	second := &domain.SCIMGroup{ID: "g_scope_b", TenantID: "t_scim_scope", DisplayName: "b", Version: 1}
	member := []domain.SCIMGroupMember{{TenantID: "t_scim_scope", MemberID: "u_scope", MemberType: "User"}}
	if err := groups.CreateWithMembers(ctx, first, member); err != nil {
		t.Fatal(err)
	}
	if err := groups.CreateWithMembers(ctx, second, member); err != nil {
		t.Fatal(err)
	}
	if err := groups.ApplyMemberChanges(ctx, first.ID, []domain.MemberChange{
		{Kind: domain.MemberChangeRemove, TargetID: "u_scope"},
	}, first); err != nil {
		t.Fatal(err)
	}
	inFirst, err := groups.ListMembers(ctx, first.ID)
	if err != nil || len(inFirst) != 0 {
		t.Fatalf("first group members = %+v, %v", inFirst, err)
	}
	inSecond, err := groups.ListMembers(ctx, second.ID)
	if err != nil || len(inSecond) != 1 || inSecond[0].MemberID != "u_scope" {
		t.Fatalf("second group must keep its member: %+v, %v", inSecond, err)
	}
}

// 嵌套组写路径拒绝间接环；被拒绝的写入不能留下部分成员关系。
func TestSCIMNestedGroupCycleRejected(t *testing.T) {
	ctx := domain.WithTenant(context.Background(), "t_scim_cycle")
	groups := repository.NewMemorySCIMGroupRepository()
	first := &domain.SCIMGroup{ID: "g_cycle_a", TenantID: "t_scim_cycle", DisplayName: "a", Version: 1}
	second := &domain.SCIMGroup{ID: "g_cycle_b", TenantID: "t_scim_cycle", DisplayName: "b", Version: 1}
	if err := groups.CreateWithMembers(ctx, second, nil); err != nil {
		t.Fatal(err)
	}
	if err := groups.CreateWithMembers(ctx, first, []domain.SCIMGroupMember{
		{TenantID: "t_scim_cycle", MemberID: second.ID, MemberType: "Group"},
	}); err != nil {
		t.Fatal(err)
	}
	cycle := []domain.MemberChange{{Kind: domain.MemberChangeAdd, Members: []domain.SCIMGroupMember{
		{TenantID: "t_scim_cycle", MemberID: first.ID, MemberType: "Group"},
	}}}
	if err := groups.ApplyMemberChanges(ctx, second.ID, cycle, second); err == nil {
		t.Fatal("indirect group cycle must be rejected")
	}
	members, err := groups.ListMembers(ctx, second.ID)
	if err != nil || len(members) != 0 {
		t.Fatalf("rejected patch left partial members: %+v, %v", members, err)
	}
	self := []domain.MemberChange{{Kind: domain.MemberChangeAdd, Members: []domain.SCIMGroupMember{
		{TenantID: "t_scim_cycle", MemberID: second.ID, MemberType: "Group"},
	}}}
	if err := groups.ApplyMemberChanges(ctx, second.ID, self, second); err == nil {
		t.Fatal("self-referencing group must be rejected")
	}
}

// ListByIDs 与 ListGroupsForMembers 必须返回真实展示名与成员映射（不再借 DryRun 丢空名）。
func TestMemorySCIMGroupBatchReadsReturnRealDisplayNames(t *testing.T) {
	ctx := domain.WithTenant(context.Background(), "t_scim_batch")
	groups := repository.NewMemorySCIMGroupRepository()
	g1 := &domain.SCIMGroup{ID: "g1", TenantID: "t_scim_batch", DisplayName: "Platform Eng", Version: 1}
	g2 := &domain.SCIMGroup{ID: "g2", TenantID: "t_scim_batch", DisplayName: "Security", Version: 1}
	if err := groups.CreateWithMembers(ctx, g1, []domain.SCIMGroupMember{
		{TenantID: "t_scim_batch", MemberID: "u1", MemberType: "User"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := groups.CreateWithMembers(ctx, g2, []domain.SCIMGroupMember{
		{TenantID: "t_scim_batch", MemberID: "u1", MemberType: "User"},
		{TenantID: "t_scim_batch", MemberID: "g1", MemberType: "Group"},
	}); err != nil {
		t.Fatal(err)
	}
	listed, err := groups.ListByIDs(ctx, []string{"g1", "g2"})
	if err != nil || len(listed) != 2 || listed[0].DisplayName != "Platform Eng" || listed[1].DisplayName != "Security" {
		t.Fatalf("ListByIDs = %+v, err=%v", listed, err)
	}
	byMember, err := groups.ListGroupsForMembers(ctx, []string{"u1"})
	if err != nil || len(byMember["u1"]) != 2 {
		t.Fatalf("ListGroupsForMembers = %+v, err=%v", byMember, err)
	}
}

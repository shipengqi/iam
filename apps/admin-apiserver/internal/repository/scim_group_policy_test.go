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
	if err := groups.Create(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := groups.Create(ctx, second); err != nil {
		t.Fatal(err)
	}
	member := []domain.SCIMGroupMember{{TenantID: "t_scim_scope", MemberID: "u_scope", MemberType: "User"}}
	if err := groups.AddMembers(ctx, first.ID, member); err != nil {
		t.Fatal(err)
	}
	if err := groups.AddMembers(ctx, second.ID, member); err != nil {
		t.Fatal(err)
	}
	if err := groups.RemoveMembers(ctx, first.ID, "u_scope"); err != nil {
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
	if err := groups.Create(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := groups.Create(ctx, second); err != nil {
		t.Fatal(err)
	}
	// 存储原语先写入 A → B，再尝试通过生产写入口追加 B → A。
	if err := groups.AddMembers(ctx, first.ID, []domain.SCIMGroupMember{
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

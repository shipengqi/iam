package groupgrant_test

import (
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/groupgrant"
)

// CORE-25 回归（真实 schema）：嵌套组展开必须生效，软删的嵌套组及其成员
// 不得再获得组绑定；按 subject 收窄的查询也要能解析嵌套组成员。
func TestReaderNestedGroupsAndSoftDeletedSubGroup(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	store := db.New(gdb)

	u2 := "u2_" + tid
	role := &domain.Role{ID: "role_" + tid, TenantID: tid, Code: "reader", Name: "Reader", ScopeType: domain.ScopeTenant}
	g1 := &domain.SCIMGroup{ID: "g1_" + tid, TenantID: tid, DisplayName: "g1", Version: 1}
	g2 := &domain.SCIMGroup{ID: "g2_" + tid, TenantID: tid, DisplayName: "g2", Version: 1}
	g3 := &domain.SCIMGroup{ID: "g3_" + tid, TenantID: tid, DisplayName: "g3", Version: 1}
	for _, row := range []any{
		role, g1, g2, g3,
		&domain.User{ID: u2, TenantID: tid, Username: u2, Status: domain.AccountActive},
	} {
		if err := gdb.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	// g3 是软删的嵌套子组：g1 -> g3 -> u2，且 g3 自己也有绑定。
	if err := gdb.Delete(&domain.SCIMGroup{}, "id = ?", g3.ID).Error; err != nil {
		t.Fatal(err)
	}
	members := []domain.SCIMGroupMember{
		{TenantID: tid, GroupID: g1.ID, MemberID: g2.ID, MemberType: "Group"},
		{TenantID: tid, GroupID: g2.ID, MemberID: uid, MemberType: "User"},
		{TenantID: tid, GroupID: g1.ID, MemberID: g3.ID, MemberType: "Group"},
		{TenantID: tid, GroupID: g3.ID, MemberID: u2, MemberType: "User"},
	}
	for i := range members {
		if err := gdb.Create(&members[i]).Error; err != nil {
			t.Fatal(err)
		}
	}
	bindings := []domain.GroupRoleBinding{
		{ID: "grant_g1_" + tid, TenantID: tid, GroupID: g1.ID, RoleID: role.ID},
		{ID: "grant_g3_" + tid, TenantID: tid, GroupID: g3.ID, RoleID: role.ID},
	}
	for i := range bindings {
		if err := gdb.Create(&bindings[i]).Error; err != nil {
			t.Fatal(err)
		}
	}
	reader := groupgrant.NewReader(store)

	all, err := reader.Load(ctx, tid)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || all[0].Subject != uid || all[0].Role != "reader" {
		t.Fatalf("bindings = %+v, want only active nested user %s", all, uid)
	}

	for _, tc := range []struct {
		subject string
		want    int
	}{{uid, 1}, {u2, 0}} {
		got, err := reader.LoadForSubject(ctx, tid, tc.subject)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != tc.want {
			t.Fatalf("LoadForSubject(%s) = %+v, want %d bindings", tc.subject, got, tc.want)
		}
	}

	groupOnly, err := reader.LoadForGroup(ctx, tid, g1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(groupOnly) != 1 || groupOnly[0].Subject != uid {
		t.Fatalf("LoadForGroup(g1) = %+v, want nested user %s", groupOnly, uid)
	}
}

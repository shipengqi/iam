package repository_test

import (
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/membership"
)

// TestMemberBatchReadsWithRealSQL verifies the grouped Organization Membership
// reads against a real migrated database. It isolates the read module from
// RBAC write setup so a scope fixture failure cannot hide SQL regressions.
func TestMemberBatchReadsWithRealSQL(t *testing.T) {
	gdb, ctx, tid, _ := dbtest.New(t)
	repo := repository.NewGormMemberRepository(db.New(gdb))

	a := "batchA" + tid
	b := "batchB" + tid
	for _, o := range []domain.Org{
		{ID: a, TenantID: tid, Code: "batchA", Name: "A", Path: "/batchA" + tid},
		{ID: b, TenantID: tid, Code: "batchB", Name: "B", Path: "/batchB" + tid},
	} {
		if err := gdb.Create(&o).Error; err != nil {
			t.Fatal(err)
		}
	}
	newUser := func(id string) string {
		u := domain.User{ID: id + tid, TenantID: tid, Username: id + tid, Status: domain.AccountActive}
		if err := gdb.Create(&u).Error; err != nil {
			t.Fatal(err)
		}
		return u.ID
	}
	u1 := newUser("batchU1")
	u2 := newUser("batchU2")
	join := func(userID, orgID string) domain.UserOrg {
		m := domain.UserOrg{ID: membership.NewID(), TenantID: tid,
			UserID: userID, OrgID: orgID, Status: domain.MembershipActive}
		if err := gdb.Create(&m).Error; err != nil {
			t.Fatal(err)
		}
		return m
	}
	visible := join(u1, a)
	hiddenPrimary := join(u1, b)
	join(u2, b)
	if err := gdb.Model(&domain.User{}).Where("id = ?", u1).
		Update("primary_membership_id", hiddenPrimary.ID).Error; err != nil {
		t.Fatal(err)
	}

	role := domain.Role{ID: "batchRole" + tid, TenantID: tid, Code: "batch_role" + tid,
		Name: "batch", ScopeType: domain.ScopeOrganization}
	if err := gdb.Create(&role).Error; err != nil {
		t.Fatal(err)
	}
	binding := domain.RoleBinding{ID: "batchBinding" + tid, TenantID: tid, UserID: u1,
		RoleID: role.ID, OrgID: a, SourceType: domain.BindingMembership, MembershipID: &visible.ID}
	if err := gdb.Create(&binding).Error; err != nil {
		t.Fatal(err)
	}

	scopeA := datascope.Scope{TenantID: tid, Orgs: map[string]bool{a: true}}
	memberships, err := repo.MembershipsForUsers(ctx, scopeA, []string{u1, u2})
	if err != nil {
		t.Fatal(err)
	}
	if len(memberships[u1]) != 1 || memberships[u1][0].OrgID != a || memberships[u1][0].IsPrimary {
		t.Fatalf("member visibility / hidden primary wrong: %+v", memberships[u1])
	}
	if len(memberships[u2]) != 0 {
		t.Fatalf("out-of-scope membership leaked: %+v", memberships[u2])
	}

	roles, err := repo.RolesForUsers(ctx, scopeA, []string{u1, u2})
	if err != nil {
		t.Fatal(err)
	}
	if len(roles[u1]) != 1 || roles[u1][0] != role.Code {
		t.Fatalf("role-query scope wrong: %+v", roles[u1])
	}
	if len(roles[u2]) != 0 {
		t.Fatalf("unexpected role for u2: %+v", roles[u2])
	}
}

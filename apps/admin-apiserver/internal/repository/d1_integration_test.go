package repository_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/membership"
)

// TestD1RealDependencies exercises trusted scope derivation, repository row
// filtering, field projection and in-transaction member rechecks against a
// real migrated SQL database. It must run with B1_DB_DSN / B1_DB_DRIVER set.
func TestD1RealDependencies(t *testing.T) {
	gdb, ctx, tid, opExact := dbtest.New(t)
	store := db.New(gdb)
	repo := repository.NewGormMemberRepository(store)
	rbacRepo := repository.NewGormRBACRepository(store)
	resolver := datascope.New(store)
	svc := service.NewMemberService(repo, resolver)

	a := "d1A" + tid
	a1 := "d1A1" + tid
	b := "d1B" + tid
	for _, o := range []domain.Org{
		{ID: a, TenantID: tid, Code: "d1A", Name: "A", Path: "/d1A" + tid},
		{ID: a1, TenantID: tid, Code: "d1A1", Name: "A1", Path: "/d1A" + tid + "/d1A1" + tid},
		{ID: b, TenantID: tid, Code: "d1B", Name: "B", Path: "/d1B" + tid},
	} {
		if err := gdb.Create(&o).Error; err != nil {
			t.Fatal(err)
		}
	}
	created := 0
	newUser := func(id string) string {
		created++
		phone := fmt.Sprintf("+8613%014d", created)
		u := domain.User{ID: id + tid, TenantID: tid, Username: id + tid, Phone: phone, Email: id + "@d1.test", Status: domain.AccountActive}
		if err := gdb.Create(&u).Error; err != nil {
			t.Fatal(err)
		}
		return u.ID
	}
	join := func(userID, orgID, status string) domain.UserOrg {
		m := domain.UserOrg{ID: membership.NewID(), TenantID: tid, UserID: userID, OrgID: orgID, Status: status}
		if err := gdb.Create(&m).Error; err != nil {
			t.Fatal(err)
		}
		return m
	}
	uA := newUser("d1uA")
	uB := newUser("d1uB")
	uAB := newUser("d1uAB")
	uNone := newUser("d1uNone")
	uSuspended := newUser("d1uSuspended")
	uA1 := newUser("d1uA1")
	join(opExact, a, domain.MembershipActive)
	join(uA, a, domain.MembershipActive)
	join(uB, b, domain.MembershipActive)
	join(uAB, a, domain.MembershipActive)
	primaryB := join(uAB, b, domain.MembershipActive)
	if err := gdb.Model(&domain.User{}).Where("id = ?", uAB).Update("primary_membership_id", primaryB.ID).Error; err != nil {
		t.Fatal(err)
	}
	suspendedMember := join(uSuspended, a, domain.MembershipSuspended)
	join(uA1, a1, domain.MembershipActive)

	permUsers := domain.Permission{ID: "d1_perm_users" + tid, TenantID: tid, Code: "d1_users_list", Resource: "/api/v1/users", Action: "*"}
	permUsersSub := domain.Permission{ID: "d1_perm_users_sub" + tid, TenantID: tid, Code: "d1_users_sub", Resource: "/api/v1/users/*", Action: "*"}
	permOrgUsers := domain.Permission{ID: "d1_perm_org_users" + tid, TenantID: tid, Code: "d1_org_users_list", Resource: "/api/v1/orgs/:id/users", Action: "*"}
	permOrgUsersSub := domain.Permission{ID: "d1_perm_org_users_sub" + tid, TenantID: tid, Code: "d1_org_users_sub", Resource: "/api/v1/orgs/:id/users/*", Action: "*"}
	permBindings := domain.Permission{ID: "d1_perm_bindings" + tid, TenantID: tid, Code: "d1_bindings_get", Resource: "/api/v1/role-bindings", Action: "get"}
	for _, p := range []domain.Permission{permUsers, permUsersSub, permOrgUsers, permOrgUsersSub, permBindings} {
		if err := rbacRepo.CreatePermission(ctx, &p); err != nil {
			t.Fatal(err)
		}
	}
	role := func(code, scopeType string) domain.Role {
		r := domain.Role{TenantID: tid, Code: code + tid, Name: code, ScopeType: scopeType}
		if err := rbacRepo.CreateRole(ctx, &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	rExact := role("d1_exact", domain.ScopeOrganization)
	rInherit := role("d1_inherit", domain.ScopeOrganization)
	rRoleRead := role("d1_role_read", domain.ScopeOrganization)
	rTenant := role("d1_tenant", domain.ScopeTenant)
	for _, id := range []string{rExact.ID, rInherit.ID, rTenant.ID} {
		for _, p := range []domain.Permission{permUsers, permUsersSub, permOrgUsers, permOrgUsersSub} {
			if err := rbacRepo.GrantPermission(ctx, tid, id, p.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := rbacRepo.GrantPermission(ctx, tid, rRoleRead.ID, permBindings.ID); err != nil {
		t.Fatal(err)
	}
	opInherit := newUser("d1opInherit")
	join(opInherit, a, domain.MembershipActive)
	opRoleRead := newUser("d1opRoleRead")
	join(opRoleRead, a, domain.MembershipActive)
	opTenant := newUser("d1opTenant")
	for _, b := range []domain.RoleBinding{
		{TenantID: tid, UserID: opExact, RoleID: rExact.ID, OrgID: a, SourceType: domain.BindingMembership},
		{TenantID: tid, UserID: opInherit, RoleID: rInherit.ID, OrgID: a, Inherit: true, SourceType: domain.BindingMembership},
		{TenantID: tid, UserID: opRoleRead, RoleID: rExact.ID, OrgID: a, SourceType: domain.BindingMembership},
		{TenantID: tid, UserID: opRoleRead, RoleID: rRoleRead.ID, OrgID: a, SourceType: domain.BindingMembership},
		{TenantID: tid, UserID: opTenant, RoleID: rTenant.ID, SourceType: domain.BindingTenant},
	} {
		if err := rbacRepo.CreateBinding(ctx, &b); err != nil {
			t.Fatal(err)
		}
	}
	targetBinding := domain.RoleBinding{TenantID: tid, UserID: uAB, RoleID: rExact.ID, OrgID: a, SourceType: domain.BindingMembership}
	if err := rbacRepo.CreateBinding(ctx, &targetBinding); err != nil {
		t.Fatal(err)
	}

	exactCtx := domain.WithUser(ctx, opExact)
	inheritCtx := domain.WithUser(ctx, opInherit)
	roleReadCtx := domain.WithUser(ctx, opRoleRead)
	tenantCtx := domain.WithUser(ctx, opTenant)

	exact, err := resolver.ResolveContext(exactCtx, "/api/v1/users", "get")
	if err != nil || exact.Empty() || !exact.Allows(a) || exact.Allows(a1) || exact.Allows(b) {
		t.Fatalf("exact scope = %+v, err = %v", exact, err)
	}
	inherited, err := resolver.ResolveContext(inheritCtx, "/api/v1/users", "get")
	if err != nil || !inherited.Allows(a) || !inherited.Allows(a1) || inherited.Allows(b) {
		t.Fatalf("inherited scope = %+v, err = %v", inherited, err)
	}

	contains := func(items []service.MemberView, id string) bool {
		for _, v := range items {
			if v.ID == id {
				return true
			}
		}
		return false
	}
	exactPage, err := svc.List(exactCtx, "/api/v1/users", "get", "", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if !contains(exactPage.Items, uA) || !contains(exactPage.Items, uAB) || !contains(exactPage.Items, uSuspended) ||
		contains(exactPage.Items, uB) || contains(exactPage.Items, uNone) || contains(exactPage.Items, uA1) {
		t.Fatalf("exact page = %+v", exactPage)
	}
	if exactPage.Total != int64(len(exactPage.Items)) || exactPage.Total != 6 {
		t.Fatalf("exact total = %d, items = %d", exactPage.Total, len(exactPage.Items))
	}
	inheritPage, err := svc.List(inheritCtx, "/api/v1/users", "get", "", 0, 100)
	if err != nil || !contains(inheritPage.Items, uA1) || inheritPage.Total != 7 {
		t.Fatalf("inherit page = %+v, err = %v", inheritPage, err)
	}
	if _, err := svc.List(exactCtx, "/api/v1/users", "get", b, 0, 100); err == nil {
		t.Fatal("out-of-scope org selector was accepted")
	}
	exported, err := svc.Export(exactCtx, "/api/v1/users/export", "get", "")
	if err != nil || len(exported) != 6 || contains(exported, uB) {
		t.Fatalf("export = %+v, err = %v", exported, err)
	}

	view, err := svc.Get(exactCtx, "/api/v1/users/:id", "get", uAB)
	if err != nil {
		t.Fatal(err)
	}
	if view.PrimaryOrgID != "" || len(view.Memberships) != 1 || view.Memberships[0].OrgID != a || view.Phone == "" || view.Email == "" {
		t.Fatalf("masked member view = %+v", view)
	}
	if len(view.Roles) != 0 {
		t.Fatalf("member query leaked roles without role query permission: %+v", view.Roles)
	}
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{"mfa_enabled", "last_login_at", "password_hash", "preferred_language", "credential_version"} {
		if strings.Contains(string(raw), leaked) {
			t.Fatalf("member view leaked %s: %s", leaked, raw)
		}
	}
	roleView, err := svc.Get(roleReadCtx, "/api/v1/users/:id", "get", uAB)
	if err != nil || len(roleView.Roles) == 0 {
		t.Fatalf("role query view = %+v, err = %v", roleView, err)
	}

	if _, err := svc.Get(exactCtx, "/api/v1/users/:id", "get", uB); err == nil {
		t.Fatal("out-of-scope member was readable")
	}
	if _, err := svc.Get(exactCtx, "/api/v1/users/:id", "get", uSuspended); err != nil {
		t.Fatalf("suspended member must remain manageable: %v", err)
	}

	// A target tenant that differs from the identity domain yields no scope.
	otherCtx := domain.WithUser(domain.WithTenant(context.Background(), tid+"other"), opExact)
	other, err := resolver.ResolveContext(otherCtx, "/api/v1/users", "get")
	if err != nil || !other.Empty() {
		t.Fatalf("source/target tenant separation failed: %+v, err = %v", other, err)
	}

	// The scope is rechecked inside the writing transaction.
	if err := svc.SetMembershipStatus(exactCtx, "/api/v1/orgs/:id/users/:membership_id/status", "patch", primaryB.ID, domain.MembershipSuspended); err == nil {
		t.Fatal("out-of-scope membership transition succeeded")
	}
	if err := svc.SetMembershipStatus(exactCtx, "/api/v1/orgs/:id/users/:membership_id/status", "patch", suspendedMember.ID, domain.MembershipActive); err != nil {
		t.Fatalf("in-scope membership restore failed: %v", err)
	}
	if err := svc.SetMembershipStatus(exactCtx, "/api/v1/orgs/:id/users/:membership_id/status", "patch", suspendedMember.ID, domain.MembershipEnded); err != nil {
		t.Fatalf("in-scope membership end failed: %v", err)
	}
	if _, err := svc.Get(exactCtx, "/api/v1/users/:id", "get", uSuspended); err == nil {
		t.Fatal("ended membership must leave the member view")
	}
	if _, err := svc.Get(tenantCtx, "/api/v1/users/:id", "get", uB); err != nil {
		t.Fatalf("tenant admin should read all scoped users: %v", err)
	}
}

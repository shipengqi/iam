package repository_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/membership"
)

// TestD2RealDependencies exercises controlled delegation catalog publishing,
// grant/revoke orchestration and tenant-level member provisioning against a
// real migrated SQL database. It must run with B1_DB_DSN / B1_DB_DRIVER set.
func TestD2RealDependencies(t *testing.T) {
	gdb, ctx, tid, _ := dbtest.New(t)
	store := db.New(gdb)
	userRepo := repository.NewGormUserRepository(store)
	orgRepo := repository.NewGormOrgRepository(store)
	rbacRepo := repository.NewGormRBACRepository(store)
	catalog := repository.NewGormRoleDelegationRepository(store)
	members := repository.NewGormMemberRepository(store)
	scopes := datascope.New(store)

	rbacSvc := service.NewRBACAdminService(rbacRepo, userRepo, orgRepo, scopes, catalog)
	deps := testsupport.UserServiceDeps(userRepo, orgRepo,
		service.NewTenantService(repository.NewGormTenantRepository(store)))
	deps.AssignmentScope = scopes
	deps.Transaction = testsupport.StoreTransaction{Store: store}
	userSvc := service.NewUserService(deps)
	memberSvc := service.NewMemberService(members, scopes, testsupport.NoopLockouts{})

	a := "d2A" + tid
	a1 := "d2A1" + tid
	a11 := "d2A11" + tid
	b := "d2B" + tid
	paths := map[string]string{a: "/" + a, a1: "/" + a + "/" + a1, a11: "/" + a + "/" + a1 + "/" + a11, b: "/" + b}
	for _, o := range []domain.Org{
		{ID: a, TenantID: tid, Code: a, Name: "A", Path: paths[a]},
		{ID: a1, TenantID: tid, Code: a1, Name: "A1", Path: paths[a1]},
		{ID: a11, TenantID: tid, Code: a11, Name: "A11", Path: paths[a11]},
		{ID: b, TenantID: tid, Code: b, Name: "B", Path: paths[b]},
	} {
		if err := gdb.Create(&o).Error; err != nil {
			t.Fatal(err)
		}
	}

	seq := 0
	newUser := func(prefix string) string {
		seq++
		u := domain.User{
			ID: prefix + tid, TenantID: tid, Username: prefix + tid,
			Phone: fmt.Sprintf("+8614%011d", seq), Email: prefix + "@d2.test",
			PasswordHash: "fixture-hash", Status: domain.AccountActive,
		}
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
	opOrg := newUser("d2op")
	opHR := newUser("d2hr")
	opTenant := newUser("d2ot")
	memberA1 := newUser("d2m1")
	memberB := newUser("d2mb")
	self := newUser("d2sf")
	tenantTarget := newUser("d2tt")
	join(opOrg, a, domain.MembershipActive)
	join(opOrg, a1, domain.MembershipActive)
	join(memberA1, a1, domain.MembershipActive)
	join(memberB, b, domain.MembershipActive)
	suspended := join(self, a1, domain.MembershipSuspended)

	// Policy coordinates are permissions.code, not HTTP route templates. One
	// row per (code, action) pair, mirroring the admin contract declarations.
	perm := func(suffix, code, action string) domain.Permission {
		p := domain.Permission{ID: "d2p" + suffix + tid, TenantID: tid, Code: code, Resource: code, Action: action}
		if err := rbacRepo.CreatePermission(ctx, &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	pDelegPublish := perm("delegpub", "delegation:update", "update")
	pDelegRead := perm("delegread", "delegation:read", "read")
	pDelegRevoke := perm("delegrevoke", "delegation:delete", "delete")
	pBindCreate := perm("bindcreate", "binding:create", "create")
	pBindDelete := perm("binddelete", "binding:delete", "delete")
	pAssign := perm("assign", "membership:create", "create")
	pReplace := perm("replace", "user-org:update", "update")
	pRoleCreate := perm("rolecreate", "role:create", "create")
	pRoleUpdate := perm("roleupdate", "role:update", "update")
	pRoleDelete := perm("roledelete", "role:delete", "delete")
	pGrant := perm("grant", "permission:create", "create")
	pRolePerm := perm("rperm", "role-permission:update", "update")
	pBiz := perm("biz", "biz:read", "read")

	role := func(code, scopeType string, perms ...domain.Permission) domain.Role {
		r := domain.Role{TenantID: tid, Code: code + tid, Name: code, ScopeType: scopeType}
		if err := rbacRepo.CreateRole(ctx, &r); err != nil {
			t.Fatal(err)
		}
		for _, p := range perms {
			if err := rbacRepo.GrantPermission(ctx, tid, r.ID, p.ID); err != nil {
				t.Fatal(err)
			}
		}
		return r
	}
	delegateRole := role("d2delegate", domain.ScopeOrganization, pDelegPublish, pDelegRead, pDelegRevoke, pBindCreate, pBindDelete, pBiz)
	targetRole := role("d2target", domain.ScopeOrganization, pBiz)
	tenantRole := role("d2tenant", domain.ScopeTenant, pDelegPublish, pDelegRead, pDelegRevoke, pBindCreate, pBindDelete, pAssign, pReplace, pRoleCreate, pRoleUpdate, pRoleDelete, pGrant, pRolePerm, pBiz)
	hrRole := role("d2hr", domain.ScopeTenant, pAssign, pReplace, pRoleCreate, pRoleUpdate, pRoleDelete, pGrant, pRolePerm)

	bind := func(userID, roleID, orgID string, inherit bool) domain.RoleBinding {
		b := domain.RoleBinding{TenantID: tid, UserID: userID, RoleID: roleID, OrgID: orgID, Inherit: inherit, SourceType: domain.BindingMembership}
		if orgID == "" {
			b.SourceType = domain.BindingTenant
		}
		if err := rbacRepo.CreateBinding(ctx, &b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	sourceBinding := bind(opOrg, delegateRole.ID, a, true)
	hrBinding := bind(opHR, hrRole.ID, "", false)
	bind(opTenant, tenantRole.ID, "", false)

	opCtx := domain.WithUser(ctx, opOrg)
	hrCtx := domain.WithUser(ctx, opHR)
	tenantCtx := domain.WithUser(ctx, opTenant)

	// Catalog publishing: the source scope bounds role and complete target scope.
	if _, err := rbacSvc.PublishDelegation(opCtx, service.DelegationInput{
		DelegateBindingID: sourceBinding.ID, RoleID: targetRole.ID,
		ScopeType: domain.ScopeOrganization, OrgID: b,
	}); err == nil {
		t.Fatal("organization delegate published a catalog entry outside its scope")
	}
	if _, err := rbacSvc.PublishDelegation(opCtx, service.DelegationInput{
		DelegateBindingID: sourceBinding.ID, RoleID: tenantRole.ID,
		ScopeType: domain.ScopeTenant,
	}); err == nil {
		t.Fatal("member delegate published a tenant-role catalog entry")
	}
	if _, err := rbacSvc.PublishDelegation(opCtx, service.DelegationInput{
		DelegateBindingID: sourceBinding.ID, RoleID: targetRole.ID,
		ScopeType: domain.ScopeOrganization, OrgID: a1,
	}); err != nil {
		t.Fatalf("publish exact A1 delegation: %v", err)
	}
	entries, err := rbacSvc.ListDelegations(opCtx)
	if err != nil || len(entries) != 1 {
		t.Fatalf("list delegations = %d, %v", len(entries), err)
	}

	// Grant orchestration: one whole role/scope pair, with target membership.
	granted, err := rbacSvc.CreateBinding(opCtx, service.BindingInput{
		UserID: memberA1, RoleID: targetRole.ID, OrgID: a1,
	})
	if err != nil {
		t.Fatalf("catalog-granted binding: %v", err)
	}
	if _, err := rbacSvc.CreateBinding(opCtx, service.BindingInput{
		UserID: memberB, RoleID: targetRole.ID, OrgID: b,
	}); err == nil {
		t.Fatal("grant crossed from A catalog into B")
	}
	if _, err := rbacSvc.CreateBinding(opCtx, service.BindingInput{
		UserID: memberA1, RoleID: targetRole.ID, OrgID: a1, Inherit: true,
	}); err == nil {
		t.Fatal("exact catalog entry authorized an inherited grant")
	}
	if _, err := rbacSvc.CreateBinding(opCtx, service.BindingInput{
		UserID: opOrg, RoleID: tenantRole.ID,
	}); err == nil {
		t.Fatal("organization delegate created an independent tenant grant")
	}
	if _, err := rbacSvc.CreateBinding(opCtx, service.BindingInput{
		UserID: opOrg, RoleID: targetRole.ID, OrgID: a1,
	}); err != nil {
		t.Fatalf("self grant with the same catalog/scope checks was rejected: %v", err)
	}
	if _, err := rbacSvc.CreateBinding(tenantCtx, service.BindingInput{
		UserID: tenantTarget, RoleID: tenantRole.ID,
	}); err != nil {
		t.Fatalf("tenant-root manager could not grant a tenant role: %v", err)
	}

	// Revoke uses the same catalog and complete scope; an out-of-scope or
	// tenant-level binding is not removable by an organization delegate.
	outOfScope := bind(memberB, targetRole.ID, b, false)
	if err := rbacSvc.DeleteBinding(opCtx, outOfScope.ID); err == nil {
		t.Fatal("organization delegate revoked a B binding")
	}
	if err := rbacSvc.DeleteBinding(opCtx, granted.ID); err != nil {
		t.Fatalf("revoke in-catalog binding: %v", err)
	}

	// Account creation and member assignment are separate permissions.
	created, err := userSvc.Create(hrCtx, service.UserCreateInput{
		Phone: "+861499900001", Email: "d2created1@d2.test", Password: "Str0ng!Pass", OrgIDs: []string{a},
	})
	if err != nil {
		t.Fatalf("tenant-level HR created and assigned account: %v", err)
	}
	if got, err := membership.New(store).List(ctx, created.ID, false); err != nil || len(got) != 1 || got[0].OrgID != a {
		t.Fatalf("created account memberships = %+v, %v", got, err)
	}
	if _, err := userSvc.Create(opCtx, service.UserCreateInput{
		Phone: "+861499900002", Email: "d2created2@d2.test", Password: "Str0ng!Pass", OrgIDs: []string{a},
	}); err == nil {
		t.Fatal("organization delegate created an account with assigned memberships")
	}
	if _, err := memberSvc.AddMembership(opCtx, memberB, a); err == nil {
		t.Fatal("organization delegate added an out-of-scope account relationship")
	}
	if _, err := memberSvc.AddMembership(hrCtx, memberB, a); err != nil {
		t.Fatalf("tenant-level assignment: %v", err)
	}
	afterAdd, err := membership.New(store).List(ctx, memberB, false)
	if err != nil || len(afterAdd) != 2 {
		t.Fatalf("assignment must preserve existing B relationship: %+v, %v", afterAdd, err)
	}
	if _, err := memberSvc.AddMembership(hrCtx, memberB, a); err != nil {
		t.Fatalf("repeat assignment must be idempotent: %v", err)
	}
	afterRepeat, err := membership.New(store).List(ctx, memberB, false)
	if err != nil || len(afterRepeat) != 2 {
		t.Fatalf("repeat assignment duplicated a relationship: %+v, %v", afterRepeat, err)
	}
	if _, err := memberSvc.AddMembership(hrCtx, self, a1); err == nil {
		t.Fatal("assignment implicitly resumed a suspended membership")
	}
	if _, err := memberSvc.SetOrgs(opCtx, memberB, []string{a}); err == nil {
		t.Fatal("organization delegate replaced all of an account's memberships")
	}

	// Role maintenance stays tenant-side; inheritance and permission ceilings
	// are checked even for a tenant-wide maintainer.
	if _, err := rbacSvc.CreateRole(opCtx, service.RoleInput{Code: "d2_org_role", ScopeType: domain.ScopeOrganization}); err == nil {
		t.Fatal("organization delegate defined a shared role")
	}
	base, err := rbacSvc.CreateRole(hrCtx, service.RoleInput{Code: "d2_base", ScopeType: domain.ScopeOrganization})
	if err != nil {
		t.Fatal(err)
	}
	child, err := rbacSvc.CreateRole(hrCtx, service.RoleInput{Code: "d2_child", ScopeType: domain.ScopeOrganization, ParentID: base.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rbacSvc.UpdateRole(hrCtx, base.ID, service.RoleInput{Code: "d2_base", ScopeType: domain.ScopeOrganization, ParentID: child.ID}); err == nil {
		t.Fatal("role inheritance cycle was accepted")
	}
	if _, err := rbacSvc.CreateRole(hrCtx, service.RoleInput{Code: "d2_mixed", ScopeType: domain.ScopeOrganization, ParentID: tenantRole.ID}); err == nil {
		t.Fatal("organization role inherited tenant authority")
	}
	if err := rbacSvc.GrantPermission(hrCtx, child.ID, pBiz.ID); err == nil {
		t.Fatal("role maintainer granted a permission it does not hold")
	}
	if err := rbacSvc.GrantPermission(hrCtx, child.ID, pAssign.ID); err != nil {
		t.Fatalf("role maintainer granted a held permission: %v", err)
	}

	// Suspended members must not regain a source-bound grant on recovery.
	if err := membership.New(store).Transition(ctx, suspended.UserID, suspended.ID, domain.MembershipActive); err != nil {
		t.Fatal(err)
	}
	effective, err := rbacSvc.ListDelegations(opCtx)
	if err != nil || len(effective) != 1 {
		t.Fatalf("catalog read after member transition = %d, %v", len(effective), err)
	}
	if err := rbacSvc.RevokeDelegation(opCtx, entries[0].ID); err != nil {
		t.Fatalf("revoke delegation: %v", err)
	}
	effective, err = rbacSvc.ListDelegations(opCtx)
	if err != nil || len(effective) != 0 {
		t.Fatalf("revoked catalog entry still listed = %d, %v", len(effective), err)
	}
	if !strings.Contains(paths[a11], a1) {
		t.Fatal("fixture organization path is inconsistent")
	}

	// Replacement owns the same membership lifecycles without changing shared credentials.
	beforeReplace, err := userRepo.GetByID(ctx, memberB)
	if err != nil {
		t.Fatal(err)
	}
	replaced, err := memberSvc.SetOrgs(hrCtx, memberB, []string{a})
	if err != nil || len(replaced) != 1 || replaced[0].OrgID != a || !replaced[0].IsPrimary {
		t.Fatalf("tenant replacement: %+v, %v", replaced, err)
	}
	afterReplace, err := userRepo.GetByID(ctx, memberB)
	if err != nil || afterReplace.CredentialVersion != beforeReplace.CredentialVersion || afterReplace.PasswordHash != beforeReplace.PasswordHash {
		t.Fatalf("membership replacement changed shared credentials: %+v, %v", afterReplace, err)
	}
	var endedGrant domain.RoleBinding
	if err := gdb.First(&endedGrant, "id = ?", outOfScope.ID).Error; err != nil {
		t.Fatal(err)
	}
	if endedGrant.RevokedAt == nil {
		t.Fatal("replacement left an ended membership's grant active")
	}
	if _, err := memberSvc.SetOrgs(hrCtx, memberB, []string{b, "missing-org"}); err == nil {
		t.Fatal("replacement accepted a missing organization")
	}
	unchanged, err := userRepo.GetByID(ctx, memberB)
	if err != nil || unchanged.Version != afterReplace.Version {
		t.Fatalf("failed replacement advanced account: %+v, %v", unchanged, err)
	}
	current, err := membership.New(store).List(ctx, memberB, false)
	if err != nil || len(current) != 1 || current[0].ID != replaced[0].ID {
		t.Fatalf("failed replacement changed lifecycles: %+v, %v", current, err)
	}

	// A request's pre-transaction policy memo cannot keep assignment authority after revocation.
	memoHR := datascope.WithRequestMemo(hrCtx)
	for _, coordinate := range [][2]string{{"user-org:update", "update"}, {"membership:create", "create"}} {
		scope, err := scopes.ResolveContext(memoHR, coordinate[0], coordinate[1])
		if err != nil || !scope.TenantWide {
			t.Fatalf("pre-revocation assignment scope: %+v, %v", scope, err)
		}
	}
	if err := rbacRepo.DeleteBinding(ctx, hrBinding.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := memberSvc.SetOrgs(memoHR, memberB, []string{b}); err == nil {
		t.Fatal("replacement reused revoked authority from request memo")
	}
	if _, err := memberSvc.AddMembership(memoHR, memberB, b); err == nil {
		t.Fatal("addition reused revoked authority from request memo")
	}
	current, err = membership.New(store).List(ctx, memberB, false)
	if err != nil || len(current) != 1 || current[0].ID != replaced[0].ID {
		t.Fatalf("revoked assignments changed lifecycles: %+v, %v", current, err)
	}

}

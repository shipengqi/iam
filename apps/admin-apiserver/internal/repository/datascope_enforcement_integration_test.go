package repository_test

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/membership"
	"github.com/iam-platform/iam/packages/go/platform/uow"
)

// TestDataScopeEnforcementRealDB verifies L3/L4 invariants against a real SQL
// database (run with B1_DB_DSN / B1_DB_DRIVER):
//  1. OrgService.List and Descendants filter by authoritative scope before SQL pagination.
//  2. Ended memberships never leak into MemberView.Memberships or PrimaryOrgID.
//  3. Request-scoped PolicyView memoization is bypassed inside db.Store.Within
//     so concurrent revocation is observed immediately on in-transaction rechecks.
func TestDataScopeEnforcementRealDB(t *testing.T) {
	gdb, ctx, tid, _ := dbtest.New(t)
	store := db.New(gdb)
	orgRepo := repository.NewGormOrgRepository(store)
	memberRepo := repository.NewGormMemberRepository(store)
	rbacRepo := repository.NewGormRBACRepository(store)
	resolver := datascope.New(store)
	orgSvc := service.NewOrgService(orgRepo, uow.New(store), resolver)
	memberSvc := service.NewMemberService(memberRepo, resolver, testsupport.NoopLockouts{})

	// Build org tree: a -> {a1, a2}, b.
	a, a1, a2, b := "dsA"+tid, "dsA1"+tid, "dsA2"+tid, "dsB"+tid
	for _, o := range []domain.Org{
		{ID: a, TenantID: tid, Code: "dsa", Name: "A", Path: "/" + a},
		{ID: a1, TenantID: tid, ParentID: a, Code: "dsa1", Name: "A1", Path: "/" + a + "/" + a1},
		{ID: a2, TenantID: tid, ParentID: a, Code: "dsa2", Name: "A2", Path: "/" + a + "/" + a2},
		{ID: b, TenantID: tid, Code: "dsb", Name: "B", Path: "/" + b},
	} {
		if err := gdb.Create(&o).Error; err != nil {
			t.Fatal(err)
		}
	}

	// Create operator and target user.
	now := time.Now().UTC().Truncate(time.Second)
	opID := "op_" + tid
	targetID := "tgt_" + tid
	for _, u := range []domain.User{
		{ID: opID, TenantID: tid, Username: "op", Email: "op@" + tid + ".test", Phone: fmt.Sprintf("+86139%08d", 1), Status: domain.AccountActive},
		{ID: targetID, TenantID: tid, Username: "tgt", Email: "tgt@" + tid + ".test", Phone: fmt.Sprintf("+86139%08d", 2), Status: domain.AccountActive, EmailVerifiedAt: &now, LastLoginAt: &now},
	} {
		if err := gdb.Create(&u).Error; err != nil {
			t.Fatal(err)
		}
	}

	// Operator is an active member of a (non-inheriting org:read & user:read).
	mStore := membership.New(store)
	if err := mStore.AddScoped(ctx, opID, a, func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	// Target user has an active membership in a AND an ended primary membership in a1.
	if err := mStore.AddScoped(ctx, targetID, a, func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if err := mStore.AddScoped(ctx, targetID, a1, func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	var mA1 domain.UserOrg
	if err := gdb.Where("tenant_id = ? AND user_id = ? AND org_id = ?", tid, targetID, a1).First(&mA1).Error; err != nil {
		t.Fatal(err)
	}
	// Mark a1 as ended (while keeping primary_membership_id pointing at it to test defensive filtering).
	if err := gdb.Model(&domain.User{}).Where("id = ?", targetID).Update("primary_membership_id", mA1.ID).Error; err != nil {
		t.Fatal(err)
	}
	endedAt := now.Add(-time.Minute)
	if err := gdb.Model(&domain.UserOrg{}).Where("id = ?", mA1.ID).
		Updates(map[string]any{"status": domain.MembershipEnded, "ended_at": &endedAt}).Error; err != nil {
		t.Fatal(err)
	}

	role := &domain.Role{ID: "r_org_" + tid, TenantID: tid, Code: "org_reader", ScopeType: domain.ScopeOrganization, OrgID: a}
	if err := rbacRepo.CreateRole(ctx, role); err != nil {
		t.Fatal(err)
	}
	for _, perm := range []domain.Permission{
		{ID: "p_org_" + tid, TenantID: tid, Code: "org:read", Action: "read"},
		{ID: "p_usr_" + tid, TenantID: tid, Code: "user:read", Action: "read"},
	} {
		p := perm
		if err := rbacRepo.CreatePermission(ctx, &p); err != nil {
			t.Fatal(err)
		}
		if err := rbacRepo.GrantPermission(ctx, tid, role.ID, p.ID); err != nil {
			t.Fatal(err)
		}
	}
	binding := &domain.RoleBinding{ID: "b_org_" + tid, TenantID: tid, UserID: opID, RoleID: role.ID, OrgID: a, Inherit: false}
	if err := rbacRepo.CreateBinding(ctx, binding); err != nil {
		t.Fatal(err)
	}

	opCtx := datascope.WithRequestMemo(domain.WithUser(ctx, opID))

	// 1. OrgService.List & Descendants only return org a (never a1/a2/b).
	orgs, err := orgSvc.List(opCtx, "", 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(orgs) != 1 || orgs[0].ID != a {
		t.Fatalf("scoped List = %+v, want only [%s]", orgs, a)
	}
	desc, err := orgSvc.Descendants(opCtx, a)
	if err != nil {
		t.Fatal(err)
	}
	if len(desc) != 1 || desc[0].ID != a {
		t.Fatalf("non-inheriting Descendants = %+v, want only [%s]", desc, a)
	}

	// 2. MemberView excludes ended membership in a1, hides PrimaryOrgID, and hides security fields.
	view, err := memberSvc.Get(opCtx, "getUser", targetID)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Memberships) != 1 || view.Memberships[0].OrgID != a {
		t.Fatalf("ended membership leaked in real DB: %+v", view.Memberships)
	}
	if view.PrimaryOrgID != "" {
		t.Fatalf("ended primary membership leaked PrimaryOrgID = %q", view.PrimaryOrgID)
	}
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	for _, secretKey := range []string{"locked_until", "email_verified_at", "last_login_at"} {
		if _, present := obj[secretKey]; present {
			t.Fatalf("org-scoped real DB MemberView leaked %q: %s", secretKey, string(raw))
		}
	}

	// 3. Request memo is populated outside tx, then bypassed inside store.Within after revocation.
	preScope, err := resolver.ResolveContext(opCtx, "org:read", "read")
	if err != nil || !preScope.Allows(a) {
		t.Fatalf("pre-revoke scope = %+v err = %v", preScope, err)
	}
	// Revoke the operator's binding concurrently.
	if err := rbacRepo.DeleteBinding(ctx, binding.ID); err != nil {
		t.Fatal(err)
	}
	// Inside a transaction, Resolver must bypass the request memo and observe the revocation immediately (ADR-0004).
	if err := store.Within(opCtx, nil, func(txctx context.Context) error {
		txScope, err := resolver.ResolveContext(txctx, "org:read", "read")
		if err != nil {
			return err
		}
		if txScope.Allows(a) {
			t.Fatalf("in-transaction recheck reused stale pre-tx memo after revocation: %+v", txScope)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

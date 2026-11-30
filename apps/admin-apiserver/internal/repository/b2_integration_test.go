package repository_test

import (
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/membership"
	"testing"
)

func TestB2RoleSourcesAndDelegationCatalog(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	store := db.New(gdb)
	repo := repository.NewGormRBACRepository(store)
	for _, o := range []domain.Org{{ID: "A" + tid, TenantID: tid, Code: "A", Name: "A", Path: "/A"}, {ID: "B" + tid, TenantID: tid, Code: "B", Name: "B", Path: "/B"}, {ID: "A1" + tid, TenantID: tid, Code: "A1", Name: "A1", Path: "/A/A1"}} {
		if err := gdb.Create(&o).Error; err != nil {
			t.Fatal(err)
		}
	}
	m := domain.UserOrg{ID: membership.NewID(), TenantID: tid, UserID: uid, OrgID: "A" + tid, Status: domain.MembershipActive}
	if err := gdb.Create(&m).Error; err != nil {
		t.Fatal(err)
	}
	orgrole := domain.Role{TenantID: tid, Code: "org-viewer", Name: "Org viewer", ScopeType: domain.ScopeOrganization}
	tenantrole := domain.Role{TenantID: tid, Code: "tenant-viewer", Name: "Tenant viewer", ScopeType: domain.ScopeTenant}
	for _, r := range []*domain.Role{&orgrole, &tenantrole} {
		if err := repo.CreateRole(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	bad := domain.RoleBinding{TenantID: tid, UserID: uid, RoleID: orgrole.ID}
	if repo.CreateBinding(ctx, &bad) == nil {
		t.Fatal("shared org role became tenant authority")
	}
	bad.OrgID = "A" + tid
	bad.RoleID = tenantrole.ID
	if repo.CreateBinding(ctx, &bad) == nil {
		t.Fatal("tenant role gained member source")
	}
	b := domain.RoleBinding{TenantID: tid, UserID: uid, RoleID: orgrole.ID, OrgID: "A" + tid, Inherit: true, SourceType: domain.BindingTenant}
	if err := repo.CreateBinding(ctx, &b); err != nil {
		t.Fatal(err)
	}
	if b.SourceType != domain.BindingMembership || b.MembershipID == nil || *b.MembershipID != m.ID {
		t.Fatal("binding accepted declared source")
	}
	tenantb := domain.RoleBinding{TenantID: tid, UserID: uid, RoleID: tenantrole.ID}
	if err := repo.CreateBinding(ctx, &tenantb); err != nil {
		t.Fatal(err)
	}
	catalog := repository.NewGormRoleDelegationRepository(store)
	entry := domain.RoleDelegation{TenantID: tid, DelegateBindingID: b.ID, RoleID: orgrole.ID, ScopeType: domain.ScopeOrganization, OrgID: "A1" + tid}
	if err := catalog.Create(ctx, &entry); err != nil {
		t.Fatal(err)
	}
	entry.OrgID = "B" + tid
	if catalog.Create(ctx, &entry) == nil {
		t.Fatal("catalog source widened to B")
	}
	entry.RoleID = tenantrole.ID
	entry.ScopeType = domain.ScopeTenant
	entry.OrgID = ""
	if catalog.Create(ctx, &entry) == nil {
		t.Fatal("member catalog created tenant role delegation")
	}
	entries, err := catalog.ForUser(ctx, uid)
	if err != nil || len(entries) != 1 {
		t.Fatalf("catalog read %d %v", len(entries), err)
	}
	if err := membership.New(store).Transition(ctx, uid, m.ID, domain.MembershipSuspended); err != nil {
		t.Fatal(err)
	}
	entries, err = catalog.ForUser(ctx, uid)
	if err != nil || len(entries) != 0 {
		t.Fatal("suspended catalog source remained usable")
	}
	var effective []domain.RoleBinding
	q, _ := db.QueryTenant(ctx, store)
	if err := membership.EffectiveBindings(q).Find(&effective).Error; err != nil {
		t.Fatal(err)
	}
	if len(effective) != 1 || effective[0].ID != tenantb.ID {
		t.Fatal("independent tenant source lost or member source survived")
	}
	if err := membership.New(store).Transition(ctx, uid, m.ID, domain.MembershipEnded); err != nil {
		t.Fatal(err)
	}
	newm := m
	newm.ID = membership.NewID()
	newm.Status = domain.MembershipActive
	newm.EndedAt = nil
	if err := gdb.Create(&newm).Error; err != nil {
		t.Fatal(err)
	}
	entries, err = catalog.ForUser(ctx, uid)
	if err != nil || len(entries) != 0 {
		t.Fatal("rejoined member recovered old delegation source")
	}
}

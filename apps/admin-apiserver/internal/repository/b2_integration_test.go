package repository_test

import (
	"errors"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/membership"
	"gorm.io/gorm"
	"testing"
	"time"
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

// TestBindingReadsUseTheEffectiveAuthority proves that management reads agree
// with what authorization enforces: a suspended membership and an expired
// binding must disappear from both, then come back on resumption.
func TestBindingReadsUseTheEffectiveAuthority(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	store := db.New(gdb)
	repo := repository.NewGormRBACRepository(store)
	org := domain.Org{ID: "A" + tid, TenantID: tid, Code: "A", Name: "A", Path: "/A"}
	if err := gdb.Create(&org).Error; err != nil {
		t.Fatal(err)
	}
	m := domain.UserOrg{ID: membership.NewID(), TenantID: tid, UserID: uid, OrgID: org.ID, Status: domain.MembershipActive}
	if err := gdb.Create(&m).Error; err != nil {
		t.Fatal(err)
	}
	role := domain.Role{TenantID: tid, Code: "reader", Name: "Reader", ScopeType: domain.ScopeOrganization}
	if err := repo.CreateRole(ctx, &role); err != nil {
		t.Fatal(err)
	}
	b := domain.RoleBinding{TenantID: tid, UserID: uid, RoleID: role.ID, OrgID: org.ID}
	if err := repo.CreateBinding(ctx, &b); err != nil {
		t.Fatal(err)
	}

	assertVisible := func(want bool, phase string) {
		t.Helper()
		list, err := repo.ListBindings(ctx, uid, datascope.Scope{TenantWide: true})
		if err != nil {
			t.Fatalf("%s: list: %v", phase, err)
		}
		found := false
		for _, row := range list {
			if row.ID == b.ID {
				found = true
			}
		}
		if found != want {
			t.Fatalf("%s: list found=%v want=%v", phase, found, want)
		}
		if _, err := repo.GetBinding(ctx, b.ID); (err == nil) != want {
			t.Fatalf("%s: get err=%v want visible=%v", phase, err, want)
		}
	}
	assertVisible(true, "active membership")

	if err := membership.New(store).Transition(ctx, uid, m.ID, domain.MembershipSuspended); err != nil {
		t.Fatal(err)
	}
	assertVisible(false, "suspended membership")
	if err := repo.CreateBinding(ctx, &domain.RoleBinding{TenantID: tid, UserID: uid, RoleID: role.ID, OrgID: org.ID}); err == nil {
		t.Fatal("suspended member accepted a new grant")
	}

	if err := membership.New(store).Transition(ctx, uid, m.ID, domain.MembershipActive); err != nil {
		t.Fatal(err)
	}
	assertVisible(true, "resumed membership")

	past := time.Now().UTC().Add(-time.Hour)
	if err := gdb.Model(&domain.RoleBinding{}).Where("id = ?", b.ID).Update("expires_at", past).Error; err != nil {
		t.Fatal(err)
	}
	assertVisible(false, "expired binding")

	if err := gdb.Model(&domain.RoleBinding{}).Where("id = ?", b.ID).Update("expires_at", nil).Error; err != nil {
		t.Fatal(err)
	}
	assertVisible(true, "restored binding")
	if _, err := repo.GetBinding(ctx, "missing"); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("missing binding returned %v", err)
	}
}

// TestListBindingsPageWithJoins 覆盖管理台「权限」列表使用的分页读：
// 查询同时 JOIN users/roles 并按名称搜索。租户条件必须限定到 role_bindings，
// Count 必须显式绑定 Model，否则 GORM 分别报 ambiguous column 和 Table not set。
func TestListBindingsPageWithJoins(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	store := db.New(gdb)
	repo := repository.NewGormRBACRepository(store)
	org := domain.Org{ID: "A" + tid, TenantID: tid, Code: "A", Name: "A", Path: "/A"}
	if err := gdb.Create(&org).Error; err != nil {
		t.Fatal(err)
	}
	m := domain.UserOrg{ID: membership.NewID(), TenantID: tid, UserID: uid, OrgID: org.ID, Status: domain.MembershipActive}
	if err := gdb.Create(&m).Error; err != nil {
		t.Fatal(err)
	}
	role := domain.Role{TenantID: tid, Code: "reader", Name: "Reader", ScopeType: domain.ScopeOrganization}
	if err := repo.CreateRole(ctx, &role); err != nil {
		t.Fatal(err)
	}
	b := domain.RoleBinding{TenantID: tid, UserID: uid, RoleID: role.ID, OrgID: org.ID}
	if err := repo.CreateBinding(ctx, &b); err != nil {
		t.Fatal(err)
	}

	rows, total, err := repo.ListBindingsPage(ctx, "", "", "", datascope.Scope{TenantWide: true}, 0, 20)
	if err != nil {
		t.Fatalf("paged list with joins: %v", err)
	}
	if total != 1 || len(rows) != 1 || rows[0].ID != b.ID {
		t.Fatalf("paged list total=%d rows=%d want binding %s", total, len(rows), b.ID)
	}

	// 搜索条件走 JOIN 后的 users.display_name；同样必须不触发歧义列错误。
	var user domain.User
	if err := gdb.Where("id = ?", uid).First(&user).Error; err != nil {
		t.Fatal(err)
	}
	rows, total, err = repo.ListBindingsPage(ctx, "", "", user.DisplayName, datascope.Scope{TenantWide: true}, 0, 20)
	if err != nil {
		t.Fatalf("paged list with join search: %v", err)
	}
	if total != 1 || len(rows) != 1 {
		t.Fatalf("join search total=%d rows=%d", total, len(rows))
	}
}

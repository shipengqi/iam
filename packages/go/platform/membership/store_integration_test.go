package membership_test

import (
	"errors"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/membership"
	"gorm.io/gorm"
	"testing"
	"time"
)

func TestB1MembershipLifecycles(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	store := membership.New(db.New(gdb))
	a, b := tid+"A", tid+"B"
	for _, id := range []string{a, b} {
		if err := gdb.Create(&domain.Org{ID: id, TenantID: tid, Code: id, Name: id, Path: "/" + id}).Error; err != nil {
			t.Fatal(err)
		}
	}
	desired := []domain.UserOrg{{TenantID: tid, UserID: uid, OrgID: a, IsPrimary: true}, {TenantID: tid, UserID: uid, OrgID: b}}
	if err := store.Replace(ctx, uid, desired); err != nil {
		t.Fatal(err)
	}
	before, _ := store.List(ctx, uid, false)
	ids := map[string]string{}
	for _, m := range before {
		ids[m.OrgID] = m.ID
	}
	if err := store.Replace(ctx, uid, desired); err != nil {
		t.Fatal(err)
	}
	after, _ := store.List(ctx, uid, false)
	for _, m := range after {
		if m.ID != ids[m.OrgID] {
			t.Fatal("repeated assignment rebuilt lifecycle")
		}
	}
	var user domain.User
	if err := gdb.First(&user, "id = ?", uid).Error; err != nil {
		t.Fatal(err)
	}
	if user.CredentialVersion != 1 || user.Status != domain.AccountActive {
		t.Fatal("assignment changed shared credentials")
	}
	role := domain.Role{ID: tid + "role", TenantID: tid, Code: "viewer", Name: "viewer"}
	if err := gdb.Create(&role).Error; err != nil {
		t.Fatal(err)
	}
	for _, org := range []string{a, b} {
		id := ids[org]
		binding := domain.RoleBinding{ID: org + "grant", TenantID: tid, UserID: uid, OrgID: org, RoleID: role.ID, MembershipID: &id, Inherit: true}
		if err := gdb.Create(&binding).Error; err != nil {
			t.Fatal(err)
		}
	}
	tenantRole := domain.Role{ID: tid + "tenant-role", TenantID: tid, Code: "tenant-viewer", Name: "Tenant viewer", ScopeType: domain.ScopeTenant}
	if err := gdb.Create(&tenantRole).Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.Create(&domain.RoleBinding{ID: tid + "global", TenantID: tid, UserID: uid, RoleID: tenantRole.ID, SourceType: domain.BindingTenant}).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	past := now.Add(-time.Hour)
	source := ids[a]
	for _, suffix := range []string{"expired", "revoked"} {
		r := domain.Role{ID: tid + suffix, TenantID: tid, Code: suffix, Name: suffix}
		if err := gdb.Create(&r).Error; err != nil {
			t.Fatal(err)
		}
		grant := domain.RoleBinding{ID: r.ID + "grant", TenantID: tid, UserID: uid, OrgID: a, RoleID: r.ID, MembershipID: &source}
		if suffix == "expired" {
			grant.ExpiresAt = &past
		} else {
			grant.RevokedAt = &now
		}
		if err := gdb.Create(&grant).Error; err != nil {
			t.Fatal(err)
		}
	}
	effective := func() int64 {
		var n int64
		if err := membership.EffectiveBindings(gdb.Where("role_bindings.tenant_id = ?", tid)).Model(&domain.RoleBinding{}).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}
	if effective() != 3 {
		t.Fatal("valid sources missing")
	}
	if err := store.Transition(ctx, uid, ids[a], domain.MembershipSuspended); err != nil {
		t.Fatal(err)
	}
	if effective() != 2 {
		t.Fatal("paused source still grants permissions")
	}
	if err := store.Transition(ctx, uid, ids[a], domain.MembershipActive); err != nil {
		t.Fatal(err)
	}
	if effective() != 3 {
		t.Fatal("valid grant did not resume")
	}
	// Fail the final account update after the member write. The real DB transaction
	// must roll back the earlier member state.
	if err := gdb.Callback().Update().Before("gorm:update").Register("b1:fail-final-write", func(tx *gorm.DB) {
		if tx.Statement.Table == "users" {
			tx.AddError(errors.New("injected final write failure"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	err := store.Transition(ctx, uid, ids[b], domain.MembershipSuspended)
	_ = gdb.Callback().Update().Remove("b1:fail-final-write")
	if err == nil || effective() != 3 {
		t.Fatal("failed transaction left a paused member")
	}
	if err := store.Replace(ctx, uid, []domain.UserOrg{{TenantID: tid, UserID: uid, OrgID: b, IsPrimary: true}}); err != nil {
		t.Fatal(err)
	}
	if effective() != 2 {
		t.Fatal("removed source still grants permissions")
	}
	if err := store.Replace(ctx, uid, desired); err != nil {
		t.Fatal(err)
	}
	current, _ := store.List(ctx, uid, false)
	for _, m := range current {
		if m.OrgID == a && m.ID == ids[a] {
			t.Fatal("rejoin reused ended member")
		}
	}
	if effective() != 2 {
		t.Fatal("rejoin revived old grants")
	}
	history, _ := store.List(ctx, uid, true)
	if len(history) != 3 {
		t.Fatalf("history count %d", len(history))
	}
	if err := store.Transition(ctx, uid, ids[a], domain.MembershipActive); !errors.Is(err, membership.ErrInvalid) {
		t.Fatal("ended lifecycle resumed")
	}
	if err := gdb.First(&user, "id = ?", uid).Error; err != nil {
		t.Fatal(err)
	}
	if user.CredentialVersion != 1 || user.Status != domain.AccountActive {
		t.Fatal("member transitions changed shared credentials")
	}
}

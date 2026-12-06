package platformauth_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
	"github.com/iam-platform/iam/packages/go/platform/platformauth"
)

func TestB2IndependentPlatformLifecycle(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	s := platformauth.New(db.New(gdb))
	hash, err := passwordhash.Default().Hash("PlatformBootstrapPassword123!")
	if err != nil {
		t.Fatal(err)
	}
	b := platformauth.Bootstrap{TenantID: tid, TenantCode: tid, UserID: uid, Username: uid, PasswordHash: hash}
	if !errors.Is(s.Initialize(ctx, b), platformauth.ErrForbidden) {
		t.Fatal("business caller could bootstrap")
	}
	sys := domain.WithSystemCall(context.Background())
	if s.Initialize(sys, b) == nil {
		t.Fatal("bootstrap adopted existing business identity")
	}
	var n int64
	gdb.Model(&domain.PlatformDomain{}).Count(&n)
	if n != 0 {
		t.Fatal("failed bootstrap left partial domain")
	}
	a, err := s.Authorize(ctx, tid, uid, tid, "tenant.manage")
	if err != nil || a.Platform || a.Allowed {
		t.Fatalf("business identity elevated: %+v %v", a, err)
	}
	b.TenantID = "p_" + tid
	b.TenantCode = "p-" + tid
	b.UserID = "p_" + uid
	b.Username = "platform-admin"
	t.Cleanup(func() {
		for _, table := range []string{"outbox_events", "operation_records", "platform_grants", "platform_accounts", "users"} {
			if err := gdb.Exec("DELETE FROM "+table+" WHERE tenant_id = ?", b.TenantID).Error; err != nil {
				t.Error(err)
			}
		}
		if err := gdb.Exec("DELETE FROM platform_domains WHERE tenant_id = ?", b.TenantID).Error; err != nil {
			t.Error(err)
		}
		if err := gdb.Exec("DELETE FROM tenants WHERE id = ?", b.TenantID).Error; err != nil {
			t.Error(err)
		}
	})
	if err := s.Initialize(sys, b); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(s.Initialize(sys, b), platformauth.ErrInitialized) {
		t.Fatal("bootstrap repeat recreated grants")
	}
	pctx := domain.WithUser(domain.WithTenant(context.Background(), b.TenantID), b.UserID)
	var tenant domain.Tenant
	gdb.First(&tenant, "id = ?", b.TenantID)
	cfg, err := tenant.Config()
	if err != nil || tenant.Kind != domain.TenantPlatform || !cfg.Auth.RequireMFA || cfg.Auth.AllowRegister || cfg.Auth.PasswordGrant {
		t.Fatal("platform authentication defaults invalid")
	}
	a, err = s.Authorize(pctx, b.TenantID, b.UserID, tid, "tenant.manage")
	if err != nil || !a.Allowed || !a.Superadmin {
		t.Fatalf("independent admin rejected: %+v %v", a, err)
	}
	if _, err = s.Authorize(ctx, b.TenantID, b.UserID, tid, "tenant.manage"); !errors.Is(err, db.ErrTenantMismatch) {
		t.Fatal("identity context overwritten")
	}
	// Target lifecycle does not prevent recovery governance; identity lifecycle does.
	gdb.Model(&domain.Tenant{}).Where("id = ?", tid).Update("status", "suspended")
	a, err = s.Authorize(pctx, b.TenantID, b.UserID, tid, "tenant.manage")
	if err != nil || !a.Allowed {
		t.Fatal("disabled business target blocked governance")
	}
	second := domain.User{ID: "second_" + uid, TenantID: b.TenantID, Username: "second", PasswordHash: hash}
	if s.CreateAccount(ctx, second) == nil {
		t.Fatal("business subject created platform account")
	}
	if err := s.CreateAccount(pctx, second); err != nil {
		t.Fatal(err)
	}
	grant := domain.PlatformGrant{TenantID: b.TenantID, UserID: second.ID, Capability: "tenant.manage", TargetTenantID: &tid}
	if s.Grant(ctx, grant) == nil {
		t.Fatal("business subject granted platform authority")
	}
	if err := s.Grant(pctx, grant); err != nil {
		t.Fatal(err)
	}
	secondctx := domain.WithUser(domain.WithTenant(context.Background(), b.TenantID), second.ID)
	a, err = s.Authorize(secondctx, b.TenantID, second.ID, tid, "tenant.manage")
	if err != nil || !a.Allowed || a.Superadmin {
		t.Fatal("limited target grant invalid")
	}
	a, err = s.Authorize(secondctx, b.TenantID, second.ID, "", "tenant.manage")
	if err != nil || a.Allowed {
		t.Fatal("limited grant gained global tenant directory")
	}
	a, err = s.Authorize(secondctx, b.TenantID, second.ID, b.TenantID, "tenant.manage")
	if err != nil || a.Allowed {
		t.Fatal("business governance grant controls platform identity")
	}
	if s.Grant(secondctx, domain.PlatformGrant{TenantID: b.TenantID, UserID: second.ID, Capability: "superadmin"}) == nil {
		t.Fatal("limited manager granted self superadmin")
	}
	var root, limited domain.PlatformGrant
	gdb.Where("tenant_id = ? AND capability = 'superadmin'", b.TenantID).First(&root)
	if !errors.Is(s.Revoke(pctx, root.ID), platformauth.ErrLastAdministrator) {
		t.Fatal("last administrator revoked")
	}
	gdb.Where("tenant_id = ? AND user_id = ?", b.TenantID, second.ID).First(&limited)
	if err := s.Revoke(pctx, limited.ID); err != nil {
		t.Fatal(err)
	}
	a, err = s.Authorize(secondctx, b.TenantID, second.ID, tid, "tenant.manage")
	if err != nil || a.Allowed || !a.Platform {
		t.Fatal("revoked platform identity fell back to business privileges")
	}
	expiry := time.Now().Add(-time.Minute)
	grant.ExpiresAt = &expiry
	if err := s.Grant(pctx, grant); err != nil {
		t.Fatal(err)
	}
	a, err = s.Authorize(secondctx, b.TenantID, second.ID, tid, "tenant.manage")
	if err != nil || a.Allowed {
		t.Fatal("expired authority allowed")
	}
	gdb.Model(&domain.User{}).Where("tenant_id = ? AND id = ?", b.TenantID, b.UserID).Update("status", "suspended")
	a, err = s.Authorize(pctx, b.TenantID, b.UserID, tid, "tenant.manage")
	if err != nil || a.Allowed || !a.Platform {
		t.Fatal("suspended platform account allowed")
	}
}

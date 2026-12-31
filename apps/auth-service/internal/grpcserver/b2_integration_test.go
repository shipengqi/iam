package grpcserver_test

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/authz"
	"github.com/iam-platform/iam/apps/auth-service/internal/grpcserver"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/policysnapshot"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/platformauth"
	authpb "github.com/iam-platform/iam/packages/go/proto"
)

func TestB2AuthoritativePlatformTarget(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	store := db.New(gdb)
	platform := platformauth.New(store)
	pid := "p_" + tid
	puid := "p_" + uid
	t.Cleanup(func() {
		for _, table := range []string{"platform_grants", "platform_accounts", "users"} {
			if err := gdb.Exec("DELETE FROM "+table+" WHERE tenant_id = ?", pid).Error; err != nil {
				t.Error(err)
			}
		}
		if err := gdb.Exec("DELETE FROM platform_domains WHERE tenant_id = ?", pid).Error; err != nil {
			t.Error(err)
		}
		if err := gdb.Exec("DELETE FROM tenants WHERE id = ?", pid).Error; err != nil {
			t.Error(err)
		}
	})
	if err := platform.Initialize(domain.WithSystemCall(context.Background()), platformauth.Bootstrap{TenantID: pid, TenantCode: pid, UserID: puid, Username: "platform", PasswordHash: "$2a$12$DssJ/rz2sINc41T1c2P7UOfDr4UdHUYkT.V/LBJRZd1ONxXS6Njcu"}); err != nil {
		t.Fatal(err)
	}
	verifier := &fakeVerifier{claims: oidc.TokenClaims{Subject: puid, TenantID: pid}}
	server := newTestServer(grpcserver.ServerDeps{Verifier: verifier, States: grpcserver.NewGormStateReader(store, grpcserver.NewGormAccountEligibility(store)), Admission: admittedStub(7), Policies: policysnapshot.NewWithStore(policysnapshot.NewGormSource(store), 0), Authorization: authz.New(authz.Deps{Verifier: testAccessVerifier{verifier}, States: grpcserver.NewGormStateReader(store, grpcserver.NewGormAccountEligibility(store)), Admission: admittedStub(7), Policies: policysnapshot.NewWithStore(policysnapshot.NewGormSource(store), 0), Platform: platform})})
	req := &authpb.AuthorizeRequest{Token: "fixture", TenantId: tid, Resource: "/api/v1/users", Action: "get"}
	resp, err := server.Authorize(context.Background(), req)
	if err != nil || !resp.GetAllowed() || !resp.GetPlatformAuthority() || resp.GetTenantId() != tid || resp.GetIdentityTenantId() != pid || resp.GetUserId() != puid {
		t.Fatalf("identity/target split invalid: %+v %v", resp, err)
	}
	// Business target is suspended; recovery governance remains possible.
	gdb.Model(&domain.Tenant{}).Where("id = ?", tid).Update("status", "suspended")
	resp, err = server.Authorize(context.Background(), req)
	if err != nil || !resp.GetAllowed() {
		t.Fatal("platform target recovery blocked")
	}
	// Actor context cannot be overwritten by the selected target.
	resp, err = server.Authorize(ctx, req)
	if err != nil || resp.GetAllowed() || resp.GetErrorCode() != grpcserver.CodeTenantMismatch {
		t.Fatal("conflicting actor context overwritten")
	}
	verifier.claims = oidc.TokenClaims{Subject: uid, TenantID: tid, Roles: []string{"superadmin"}}
	gdb.Model(&domain.Tenant{}).Where("id = ?", tid).Update("status", "active")
	req.Resource = "/api/v1/tenants"
	resp, err = server.Authorize(context.Background(), req)
	if err != nil || resp.GetAllowed() || resp.GetPlatformAuthority() {
		t.Fatal("business claim became platform authority")
	}
	req.Resource = "/api/v1/users"
	req.TenantId = pid
	resp, err = server.Authorize(context.Background(), req)
	if err != nil || resp.GetAllowed() || resp.GetErrorCode() != grpcserver.CodeTenantMismatch {
		t.Fatal("business subject selected platform target")
	}
	// Lost platform authority cannot be replaced by a business role claim.
	verifier.claims = oidc.TokenClaims{Subject: puid, TenantID: pid, Roles: []string{"superadmin"}}
	req.TenantId = tid
	if err := gdb.Model(&domain.PlatformGrant{}).Where("tenant_id = ?", pid).Update("revoked_at", gdb.NowFunc()).Error; err != nil {
		t.Fatal(err)
	}
	resp, err = server.Authorize(context.Background(), req)
	if err != nil || resp.GetAllowed() || resp.GetPlatformAuthority() {
		t.Fatal("revoked grant survived via token role")
	}
}

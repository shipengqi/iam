package datascope

import (
	"context"
	"errors"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/admincontract"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type stubResolver struct {
	scope Scope
	err   error
	calls int
}

func (s *stubResolver) ResolveContext(context.Context, string, string) (Scope, error) {
	s.calls++
	return s.scope, s.err
}

func (s *stubResolver) Resolve(context.Context, string, string, string) (Scope, error) {
	s.calls++
	return s.scope, s.err
}

func TestGateEnforceRouteMatrix(t *testing.T) {
	ctx := domain.WithUser(domain.WithTenant(context.Background(), "t_1"), "u_1")

	t.Run("platform route bypasses tenant scope", func(t *testing.T) {
		r := &stubResolver{err: errors.New("must not be called")}
		route, _ := admincontract.RouteByID("listTenants")
		if _, err := NewGate(r).EnforceRoute(ctx, route); err != nil {
			t.Fatalf("platform route failed: %v", err)
		}
		if r.calls != 0 {
			t.Fatalf("resolver calls = %d, want 0", r.calls)
		}
	})

	t.Run("tenant_only rejects org-scoped caller with 403", func(t *testing.T) {
		r := &stubResolver{scope: Scope{TenantID: "t_1", Orgs: map[string]bool{"org_a": true}}}
		route, _ := admincontract.RouteByID("listApps")
		_, err := NewGate(r).EnforceRoute(ctx, route)
		var apiErr *response.APIError
		if !errors.As(err, &apiErr) || apiErr.Code != response.CodeForbidden {
			t.Fatalf("err = %v, want 403 FORBIDDEN", err)
		}
	})

	t.Run("tenant_only accepts tenant-wide caller", func(t *testing.T) {
		r := &stubResolver{scope: Scope{TenantID: "t_1", TenantWide: true}}
		route, _ := admincontract.RouteByID("listApps")
		scope, err := NewGate(r).EnforceRoute(ctx, route)
		if err != nil || !scope.TenantWide {
			t.Fatalf("scope=%+v err=%v, want TenantWide", scope, err)
		}
	})

	t.Run("org_scoped returns organization scope", func(t *testing.T) {
		r := &stubResolver{scope: Scope{TenantID: "t_1", Orgs: map[string]bool{"org_a": true}}}
		route, _ := admincontract.RouteByID("listOrgs")
		scope, err := NewGate(r).EnforceRoute(ctx, route)
		if err != nil || !scope.Allows("org_a") || scope.Allows("org_b") {
			t.Fatalf("scope=%+v err=%v, want only org_a", scope, err)
		}
	})

	t.Run("missing data scope fails closed with 403", func(t *testing.T) {
		r := &stubResolver{scope: Scope{TenantID: "t_1", TenantWide: true}}
		_, err := NewGate(r).EnforceRoute(ctx, admincontract.Route{ID: "broken"})
		var apiErr *response.APIError
		if !errors.As(err, &apiErr) || apiErr.Code != response.CodeForbidden {
			t.Fatalf("err = %v, want 403 FORBIDDEN", err)
		}
	})

	t.Run("subject missing maps to 403 and store failure maps to 503", func(t *testing.T) {
		route, _ := admincontract.RouteByID("listApps")
		_, err := NewGate(&stubResolver{err: ErrSubjectMissing}).EnforceRoute(ctx, route)
		var apiErr *response.APIError
		if !errors.As(err, &apiErr) || apiErr.Code != response.CodeForbidden {
			t.Fatalf("missing subject err = %v, want 403 FORBIDDEN", err)
		}
		_, err = NewGate(&stubResolver{err: errors.New("db unavailable")}).EnforceRoute(ctx, route)
		if !errors.As(err, &apiErr) || apiErr.Code != response.CodeStateUnavailable {
			t.Fatalf("store error err = %v, want 503 STATE_UNAVAILABLE", err)
		}
	})
}

func TestGatePlatformAuthorityProjectsToTenantWide(t *testing.T) {
	// Target tenant has zero ordinary role bindings for the platform account.
	r := &stubResolver{scope: Scope{TenantID: "t_target"}}
	route, _ := admincontract.RouteByID("listSCIMTokens")

	plainCtx := domain.WithUser(domain.WithTenant(context.Background(), "t_target"), "plat_admin")
	if _, err := NewGate(r).EnforceRoute(plainCtx, route); err == nil {
		t.Fatal("without platform authority, empty tenant scope must be rejected")
	}

	platCtx := domain.WithPlatformAuthority(plainCtx, true)
	r.calls = 0
	scope, err := NewGate(r).EnforceRoute(platCtx, route)
	if err != nil || !scope.TenantWide || scope.TenantID != "t_target" {
		t.Fatalf("platform authority scope = %+v err = %v, want TenantWide on t_target", scope, err)
	}
	if r.calls != 0 {
		t.Fatalf("platform authority should not query target tenant bindings, got %d calls", r.calls)
	}

	// Platform authority still fails closed if authenticated subject is absent.
	noUser := domain.WithPlatformAuthority(domain.WithTenant(context.Background(), "t_target"), true)
	_, err = NewGate(r).EnforceRoute(noUser, route)
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeForbidden {
		t.Fatalf("platform authority without subject err = %v, want 403 FORBIDDEN", err)
	}
}

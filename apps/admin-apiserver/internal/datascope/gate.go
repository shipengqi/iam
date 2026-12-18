package datascope

import (
	"context"
	"errors"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/admincontract"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// ScopeResolver is the read seam behind Gate. *Resolver is the production
// adapter; in-memory adapters satisfy the same interface in tests.
type ScopeResolver interface {
	ResolveContext(ctx context.Context, resource, action string) (Scope, error)
	Resolve(ctx context.Context, subject, resource, action string) (Scope, error)
}

// Gate is the single authoritative data-scope enforcement module shared by the
// HTTP entry seam and service-layer rechecks. It owns route-declaration lookup,
// platform-authority projection, TenantOnly enforcement, and fail-closed error
// classification.
type Gate struct {
	resolver ScopeResolver
}

func NewGate(resolver ScopeResolver) *Gate {
	return &Gate{resolver: resolver}
}

// MapError is the canonical error classification for scope resolution across
// middleware and services: missing subject / undeclared route -> 403;
// unavailable authoritative state -> 503.
func MapError(err error) error {
	if err == nil {
		return nil
	}
	var apiErr *response.APIError
	if errors.As(err, &apiErr) {
		return apiErr
	}
	if errors.Is(err, ErrSubjectMissing) || errors.Is(err, ErrInvalidInput) || errors.Is(err, ErrRouteNotDeclared) {
		return response.NewAPIError(response.CodeForbidden, "authenticated subject or route scope is invalid", nil)
	}
	return response.NewAPIError(response.CodeStateUnavailable, "authoritative policy state is unavailable", nil)
}

// EnforceRoute applies a declared route's DataScope at the mandatory entry seam.
func (g *Gate) EnforceRoute(ctx context.Context, route admincontract.Route) (Scope, error) {
	switch route.DataScope {
	case admincontract.DataScopePlatform:
		return Scope{}, nil
	case admincontract.DataScopeTenantOnly:
		scope, err := g.resolvePermission(ctx, route.Perm.Resource, route.Perm.Action)
		if err != nil {
			return Scope{}, err
		}
		if !scope.TenantWide {
			return Scope{}, response.NewAPIError(response.CodeForbidden,
				"this route requires tenant-level authority", nil)
		}
		return scope, nil
	case admincontract.DataScopeOrgScoped:
		return g.resolvePermission(ctx, route.Perm.Resource, route.Perm.Action)
	default:
		// Missing or unknown declaration fails closed.
		return Scope{}, MapError(ErrRouteNotDeclared)
	}
}

// ResolveRoute resolves the authoritative scope for a declared route ID.
func (g *Gate) ResolveRoute(ctx context.Context, routeID string) (Scope, error) {
	route, ok := admincontract.RouteByID(routeID)
	if !ok {
		return Scope{}, MapError(ErrRouteNotDeclared)
	}
	return g.resolvePermission(ctx, route.Perm.Resource, route.Perm.Action)
}

// RequireTenantWide enforces that the caller holds tenant-wide authority on the
// declared route ID, with an optional caller-facing denial message.
func (g *Gate) RequireTenantWide(ctx context.Context, routeID, deniedMessage string) error {
	scope, err := g.ResolveRoute(ctx, routeID)
	if err != nil {
		return err
	}
	if !scope.TenantWide {
		if deniedMessage == "" {
			deniedMessage = "tenant-level authority is required"
		}
		return response.NewAPIError(response.CodeForbidden, deniedMessage, nil)
	}
	return nil
}

// ResolvePermission resolves the current subject's scope for an explicit
// semantic permission coordinate (used by multi-permission superset checks).
func (g *Gate) ResolvePermission(ctx context.Context, resource, action string) (Scope, error) {
	return g.resolvePermission(ctx, resource, action)
}

// ResolveSubjectPermission resolves an explicit subject's scope for a semantic
// permission coordinate.
func (g *Gate) ResolveSubjectPermission(ctx context.Context, subject, resource, action string) (Scope, error) {
	if subject == "" || resource == "" || action == "" {
		return Scope{}, MapError(ErrInvalidInput)
	}
	if scope, ok, err := platformScopeForSubject(ctx, subject); ok || err != nil {
		return scope, MapError(err)
	}
	if g == nil || g.resolver == nil {
		return Scope{}, MapError(errors.New("datascope: resolver not configured"))
	}
	scope, err := g.resolver.Resolve(ctx, subject, resource, action)
	if err != nil {
		return Scope{}, MapError(err)
	}
	return scope, nil
}

func (g *Gate) resolvePermission(ctx context.Context, resource, action string) (Scope, error) {
	if resource == "" || action == "" {
		return Scope{}, MapError(ErrInvalidInput)
	}
	if domain.HasPlatformAuthority(ctx) {
		subject, ok := domain.UserIDFromContext(ctx)
		if !ok || subject == "" {
			return Scope{}, MapError(ErrSubjectMissing)
		}
		tenantID, err := db.ResolveTenant(ctx)
		if err != nil {
			return Scope{}, MapError(err)
		}
		return Scope{TenantID: tenantID, TenantWide: true}, nil
	}
	if g == nil || g.resolver == nil {
		return Scope{}, MapError(errors.New("datascope: resolver not configured"))
	}
	scope, err := g.resolver.ResolveContext(ctx, resource, action)
	if err != nil {
		return Scope{}, MapError(err)
	}
	return scope, nil
}

func platformScopeForSubject(ctx context.Context, subject string) (Scope, bool, error) {
	if !domain.HasPlatformAuthority(ctx) {
		return Scope{}, false, nil
	}
	ctxSubject, ok := domain.UserIDFromContext(ctx)
	if !ok || ctxSubject != subject {
		return Scope{}, false, nil
	}
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return Scope{}, true, err
	}
	return Scope{TenantID: tenantID, TenantWide: true}, true, nil
}

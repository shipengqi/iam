// Package admincontract is the single owner of the management-plane HTTP
// interface. Both adapters derive from it: the gin router registers Route
// descriptors, and the console-web client is generated from the same data.
//
// Permission mirrors the server-side authorize middleware: resource is the
// semantic permissions.code and action is the semantic verb. HTTP routing is
// only the transport; route templates are never the policy object.
// Authorization itself stays on the server; this package only describes the
// resource/action pair that the server checks.
package admincontract

import "strings"

// Method is an HTTP method supported by the management plane.
type Method string

const (
	MethodGet    Method = "GET"
	MethodPost   Method = "POST"
	MethodPut    Method = "PUT"
	MethodPatch  Method = "PATCH"
	MethodDelete Method = "DELETE"
)

// Scope selects the middleware group a route is registered on.
// Platform routes bypass tenant filtering; tenant routes carry X-Tenant-ID.
type Scope string

const (
	ScopePlatform Scope = "platform"
	ScopeTenant   Scope = "tenant"
)

// DataScope declares the authoritative organization data-scope requirement of a
// management route. Every route must declare one explicitly; an empty or
// unknown value fails validation at init time and fails closed at request time.
type DataScope string

const (
	// DataScopePlatform is served under independent platform authority (ADR-0002).
	DataScopePlatform DataScope = "platform"
	// DataScopeTenantOnly requires tenant-wide authority; org-scoped callers are rejected with 403.
	DataScopeTenantOnly DataScope = "tenant_only"
	// DataScopeOrgScoped allows organization-scoped callers within their authorized scope.
	DataScopeOrgScoped DataScope = "org_scoped"
)

// Refresh declares what a successful live write invalidates on the client.
type Refresh string

const (
	RefreshServer Refresh = "server"
	RefreshNone   Refresh = "none"
)

// Permission is the semantic resource/action pair consumed by the authorize
// middleware. Resource matches permissions.code.
type Permission struct {
	Resource string `json:"resource"`
	Action   string `json:"action"`
}

// Route describes one registered management endpoint. ID is stable across
// languages: gin uses it for handler dispatch, generated TS uses it as the
// path-builder key. Intent is empty for endpoints with no console write action.
//
// Perm is the declared semantic permission coordinate. It is a stable business
// identifier: renaming a route ID must never move the policy object. The field
// is not named Permission because the accessor of that name would collide.
type Route struct {
	ID        string
	Method    Method
	Path      string
	Scope     Scope
	DataScope DataScope
	Intent    string
	Perm      Permission
}

// Permission returns the declared semantic permission coordinates for the
// route. HTTP method/path stay transport concerns.
func (r Route) Permission() Permission { return r.Perm }

// RouteFor resolves the declared route descriptor by transport method and gin
// FullPath. Missing declarations fail closed.
func RouteFor(method, fullPath string) (Route, bool) {
	want := strings.ToUpper(strings.TrimSpace(method))
	for _, route := range Routes {
		if route.Path == fullPath && string(route.Method) == want {
			return route, true
		}
	}
	return Route{}, false
}

// PermissionFor resolves the declared semantic permission by transport route.
// Missing declarations fail closed: callers must not invent a policy object.
func PermissionFor(method, fullPath string) (Permission, bool) {
	route, ok := RouteFor(method, fullPath)
	if !ok {
		return Permission{}, false
	}
	return route.Permission(), true
}

// Intent describes one console write intent. RouteID is the primary route and
// is empty exactly for local-only intents (no server endpoint exists for them).
// AlsoRouteIDs holds the remaining endpoints needed to carry out one intent
// when the server cannot perform it atomically; AllRouteIDs is the complete
// generated binding used by the client adapter.
type Intent struct {
	ID           string
	RouteID      string
	AlsoRouteIDs []string
	LocalOnly    bool
	Label        string
	Refresh      Refresh
}

// AllRouteIDs returns every route backing the intent, primary first.
func (i Intent) AllRouteIDs() []string {
	if i.RouteID == "" {
		return nil
	}
	return append([]string{i.RouteID}, i.AlsoRouteIDs...)
}

// RouteByID resolves a route by its stable cross-language ID.
func RouteByID(id string) (Route, bool) {
	for _, route := range Routes {
		if route.ID == id {
			return route, true
		}
	}
	return Route{}, false
}

// RouteForIntent resolves the route backing a live write intent.
func RouteForIntent(intentID string) (Route, bool) {
	for _, intent := range Intents {
		if intent.ID == intentID && intent.RouteID != "" {
			return RouteByID(intent.RouteID)
		}
	}
	return Route{}, false
}

// TenantScopedPath reports whether a gin FullPath is declared as a tenant-scope
// management route. Both admin middleware and auth-service policy evaluation use
// this so platform-only guards never swallow tenant self-service endpoints.
func TenantScopedPath(fullPath string) bool {
	for _, route := range Routes {
		if route.Path == fullPath && route.Scope == ScopeTenant {
			return true
		}
	}
	return false
}

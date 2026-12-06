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

// Refresh declares what a successful live write invalidates on the client.
type Refresh string

const (
	RefreshServer Refresh = "server"
	RefreshNone   Refresh = "none"
)

// Permission is the semantic resource/action pair consumed by the authorize
// middleware. Resource is derived from the route ID and matches permissions.code.
type Permission struct {
	Resource string `json:"resource"`
	Action   string `json:"action"`
}

// Attrs 把语义权限坐标放进现有 AuthorizeRequest.attrs，避免为了新增两个字段
// 改动 proto 线格式；transport path 仍保留给平台授权分支判定。
func (p Permission) Attrs() map[string]string {
	return map[string]string{
		PermissionResourceAttr: p.Resource,
		PermissionActionAttr:   p.Action,
	}
}

const (
	PermissionResourceAttr = "iam.permission.resource"
	PermissionActionAttr   = "iam.permission.action"
)

// Route describes one registered management endpoint. ID is stable across
// languages: gin uses it for handler dispatch, generated TS uses it as the
// path-builder key. Intent is empty for endpoints with no console write action.
type Route struct {
	ID     string
	Method Method
	Path   string
	Scope  Scope
	Intent string
}

// Permission returns the semantic permission coordinates for the route.
// The route ID is the stable source; HTTP method/path stay transport concerns.
func (r Route) Permission() Permission {
	resource, action := permissionCode(r.ID)
	return Permission{Resource: resource, Action: action}
}

// PermissionFor resolves the declared semantic permission by transport route.
// Missing declarations fail closed: callers must not invent a policy object.
func PermissionFor(method, fullPath string) (Permission, bool) {
	want := strings.ToUpper(strings.TrimSpace(method))
	for _, route := range Routes {
		if route.Path == fullPath && string(route.Method) == want {
			return route.Permission(), true
		}
	}
	return Permission{}, false
}

func permissionCode(routeID string) (string, string) {
	parts := camelParts(routeID)
	first := strings.ToLower(parts[0])
	action, ok := actionAliases[first]
	if !ok {
		action = first
	}
	domainParts := parts[1:]
	if len(domainParts) == 0 {
		domainParts = parts
	}
	last := len(domainParts) - 1
	plural := strings.ToLower(domainParts[last])
	switch {
	case strings.HasSuffix(plural, "ies"):
		domainParts[last] = domainParts[last][:len(domainParts[last])-3] + "y"
	case strings.HasSuffix(plural, "s") && !strings.HasSuffix(plural, "ss") && !strings.HasSuffix(plural, "ics"):
		domainParts[last] = domainParts[last][:len(domainParts[last])-1]
	}
	return strings.ToLower(strings.Join(domainParts, "-")) + ":" + action, action
}

func camelParts(value string) []string {
	parts := []string{}
	start := 0
	for i := 1; i < len(value); i++ {
		if !isUpper(value[i]) {
			continue
		}
		prevUpper := isUpper(value[i-1])
		nextLower := i+1 < len(value) && value[i+1] >= 'a' && value[i+1] <= 'z'
		if !prevUpper || nextLower {
			parts = append(parts, value[start:i])
			start = i
		}
	}
	return append(parts, value[start:])
}

func isUpper(c byte) bool { return c >= 'A' && c <= 'Z' }

var actionAliases = map[string]string{
	"create": "create", "add": "create", "bind": "create", "grant": "create",
	"get": "read", "list": "read", "export": "read", "descendants": "read", "analytics": "read", "verify": "verify",
	"update": "update", "set": "update", "move": "update", "save": "update", "publish": "update",
	"rotate": "update", "reset": "update", "unlock": "update", "mark": "update", "resend": "update",
	"confirm": "update", "change": "update", "assign": "update", "approve": "update", "test": "update",
	"delete": "delete", "remove": "delete", "revoke": "delete",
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

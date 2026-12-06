package admincontract

import (
	"os"
	"strings"
	"testing"
)

func TestRoutesWellFormed(t *testing.T) {
	if len(Routes) != 91 {
		t.Fatalf("route count = %d, want 91", len(Routes))
	}
	ids := map[string]bool{}
	endpoints := map[string]bool{}
	for _, route := range Routes {
		if ids[route.ID] {
			t.Errorf("duplicate route ID %q", route.ID)
		}
		ids[route.ID] = true
		endpoint := string(route.Method) + " " + route.Path
		if endpoints[endpoint] {
			t.Errorf("duplicate endpoint %q", endpoint)
		}
		endpoints[endpoint] = true
		if !strings.HasPrefix(route.Path, "/api/v1/") {
			t.Errorf("%s: path %q missing /api/v1 prefix", route.ID, route.Path)
		}
		switch route.Method {
		case MethodGet, MethodPost, MethodPut, MethodPatch, MethodDelete:
		default:
			t.Errorf("%s: unsupported method %q", route.ID, route.Method)
		}
		switch route.Scope {
		case ScopePlatform, ScopeTenant:
		default:
			t.Errorf("%s: unsupported scope %q", route.ID, route.Scope)
		}
		for _, segment := range strings.Split(route.Path, "/") {
			if strings.HasPrefix(segment, ":") && len(segment) == 1 {
				t.Errorf("%s: empty path param in %q", route.ID, route.Path)
			}
		}
		permission := route.Permission()
		if strings.HasPrefix(permission.Resource, "/") || !strings.Contains(permission.Resource, ":") {
			t.Errorf("%s: permission resource = %q, want semantic code", route.ID, permission.Resource)
		}
		if permission.Action == "" {
			t.Errorf("%s: permission action is empty", route.ID)
		}
	}
}

func TestIntentsAndRoutesAgree(t *testing.T) {
	if len(Intents) != 42 {
		t.Fatalf("intent count = %d, want 42", len(Intents))
	}
	ids := map[string]bool{}
	localCount := 0
	for _, intent := range Intents {
		if ids[intent.ID] {
			t.Errorf("duplicate intent ID %q", intent.ID)
		}
		ids[intent.ID] = true
		if intent.Label == "" {
			t.Errorf("%s: empty label", intent.ID)
		}
		if intent.LocalOnly {
			localCount++
			if intent.RouteID != "" || len(intent.AllRouteIDs()) != 0 || intent.Refresh != RefreshNone {
				t.Errorf("%s: local-only intent must have no route and no refresh", intent.ID)
			}
			continue
		}
		if intent.Refresh != RefreshServer {
			t.Errorf("%s: live intent must refresh server", intent.ID)
		}
		all := intent.AllRouteIDs()
		if len(all) == 0 || all[0] != intent.RouteID {
			t.Errorf("%s: primary route missing from AllRouteIDs", intent.ID)
		}
		for _, routeID := range all {
			route, ok := RouteByID(routeID)
			if !ok {
				t.Errorf("%s: route %q not declared", intent.ID, routeID)
				continue
			}
			if route.Intent != intent.ID {
				t.Errorf("%s: route %q declares intent %q", intent.ID, route.ID, route.Intent)
			}
		}
		if got, ok := RouteForIntent(intent.ID); !ok || got.ID != intent.RouteID {
			t.Errorf("%s: RouteForIntent did not resolve %q", intent.ID, intent.RouteID)
		}
	}
	if localCount != 3 {
		t.Errorf("local-only intent count = %d, want 3", localCount)
	}
	for _, route := range Routes {
		if route.Intent == "" {
			continue
		}
		if !ids[route.Intent] {
			t.Errorf("%s: undeclared intent %q", route.ID, route.Intent)
			continue
		}
		if route.Scope != ScopeTenant || route.Method == MethodGet {
			t.Errorf("%s: write intent on a read or platform route", route.ID)
		}
	}
}

func TestRolePermissionsIntentBindsBothRoutes(t *testing.T) {
	var intent *Intent
	for i := range Intents {
		if Intents[i].ID == "ROLE_PERMISSIONS_SET" {
			intent = &Intents[i]
			break
		}
	}
	if intent == nil {
		t.Fatal("ROLE_PERMISSIONS_SET intent not declared")
	}
	want := []string{"grantPermission", "revokePermission"}
	got := intent.AllRouteIDs()
	if len(got) != len(want) {
		t.Fatalf("AllRouteIDs = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("AllRouteIDs = %v, want %v", got, want)
		}
	}
	for _, id := range []string{"ROLE_PERMISSIONS_SAVE", "ROLE_PERMISSIONS_REVOKE"} {
		for _, declared := range Intents {
			if declared.ID == id {
				t.Errorf("obsolete intent %q still declared", id)
			}
		}
	}
}

func TestTenantScopedPath(t *testing.T) {
	if !TenantScopedPath("/api/v1/tenants/me/config") {
		t.Error("tenant self-service config route must be tenant-scoped")
	}
	if TenantScopedPath("/api/v1/tenants/:id/config") {
		t.Error("platform config route must not be tenant-scoped")
	}
	if TenantScopedPath("/api/v1/unknown") {
		t.Error("undeclared path must not be tenant-scoped")
	}
}

func TestGeneratedTSMatchesCheckedInFile(t *testing.T) {
	want := GenerateTS()
	got, err := os.ReadFile(GeneratedFilePath())
	if err != nil {
		t.Fatalf("read generated TS: %v (run make gen-contract)", err)
	}
	if string(got) != string(want) {
		t.Errorf("generated TS drifted; run make gen-contract\n got: %d bytes\nwant: %d bytes", len(got), len(want))
	}
}

func TestPermissionForUsesSemanticCode(t *testing.T) {
	for _, tc := range []struct {
		method   Method
		path     string
		resource string
		action   string
	}{
		{MethodGet, "/api/v1/users", "user:read", "read"},
		{MethodPost, "/api/v1/users", "user:create", "create"},
		{MethodDelete, "/api/v1/roles/:id", "role:delete", "delete"},
		{MethodGet, "/api/v1/audit-logs/export", "audit-log:read", "read"},
		{MethodPost, "/api/v1/abac-policies", "abac-policy:create", "create"},
		{MethodGet, "/api/v1/abac-policies", "abac-policy:read", "read"},
	} {
		got, ok := PermissionFor(string(tc.method), tc.path)
		if !ok || got.Resource != tc.resource || got.Action != tc.action {
			t.Fatalf("%s %s: permission = %+v ok=%v, want %s/%s", tc.method, tc.path, got, ok, tc.resource, tc.action)
		}
		attrs := got.Attrs()
		if attrs[PermissionResourceAttr] != tc.resource || attrs[PermissionActionAttr] != tc.action {
			t.Fatalf("attrs = %v", attrs)
		}
	}
	if _, ok := PermissionFor(string(MethodPatch), "/api/v1/not-declared"); ok {
		t.Fatal("undeclared route must not resolve to a permission")
	}
}

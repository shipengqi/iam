package admincontract

import (
	"os"
	"strings"
	"testing"
)

func TestRoutesWellFormed(t *testing.T) {
	if len(Routes) != 101 {
		t.Fatalf("route count = %d, want 101", len(Routes))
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
		case ScopePlatform:
			if route.DataScope != DataScopePlatform {
				t.Errorf("%s: platform route data scope = %q, want %q", route.ID, route.DataScope, DataScopePlatform)
			}
		case ScopeTenant:
			if route.DataScope != DataScopeTenantOnly && route.DataScope != DataScopeOrgScoped {
				t.Errorf("%s: tenant route data scope = %q, want tenant_only or org_scoped", route.ID, route.DataScope)
			}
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
	if len(Intents) != 55 {
		t.Fatalf("intent count = %d, want 55", len(Intents))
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
	if localCount != 2 {
		t.Errorf("local-only intent count = %d, want 2", localCount)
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

func TestRolePermissionsIntentUsesAtomicRoute(t *testing.T) {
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
	want := []string{"setRolePermissions"}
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

func TestPermissionForUsesDeclaredSemanticCode(t *testing.T) {
	// 坐标从 Route 声明读取，测试不再重打一遍字面量：其中若干历史拼写
	// （membership-statu / user-statu / id-p）已冻结为策略语义，改名会让既有
	// 角色绑定失效；这里只验证 transport 能解析回同一个声明，不为错字背书。
	for _, id := range []string{
		"listUsers", "createUser", "deleteRole", "exportAuditLogs",
		"createABACPolicy", "listABACPolicies", "setMembershipStatus",
		"setUserStatus", "createIdP", "logoutAllUser",
	} {
		route, ok := RouteByID(id)
		if !ok {
			t.Fatalf("route %s is not declared", id)
		}
		got, ok := PermissionFor(string(route.Method), route.Path)
		if !ok || got != route.Perm {
			t.Fatalf("%s %s: permission = %+v ok=%v, want declared %+v", route.Method, route.Path, got, ok, route.Perm)
		}
		if strings.HasPrefix(got.Resource, "/") || got.Action == "" {
			t.Fatalf("%s: unstable semantic permission coordinates: %+v", id, got)
		}
	}
	if _, ok := PermissionFor(string(MethodPatch), "/api/v1/not-declared"); ok {
		t.Fatal("undeclared route must not resolve to a permission")
	}
}

func TestValidateAcceptsDeclaredContract(t *testing.T) {
	if err := Validate(); err != nil {
		t.Fatalf("declared contract is invalid: %v", err)
	}
}

func TestValidateRejectsMalformedPermissionCoordinates(t *testing.T) {
	original := Routes
	defer func() { Routes = original }()

	for _, tc := range []struct {
		name   string
		mutate func(*Route)
	}{
		{"route template", func(r *Route) { r.Perm.Resource = "/api/v1/users" }},
		{"whitespace", func(r *Route) { r.Perm.Resource = "user:read " }},
		{"extra colon", func(r *Route) { r.Perm.Resource = "user:read:extra" }},
		{"undeclared verb", func(r *Route) { r.Perm.Action = "fetch" }},
		{"suffix drift", func(r *Route) { r.Perm.Action = "update" }},
		{"missing data scope", func(r *Route) { r.DataScope = "" }},
		{"unknown data scope", func(r *Route) { r.DataScope = DataScope("custom") }},
		{"platform route with tenant data scope", func(r *Route) { r.Scope = ScopePlatform; r.DataScope = DataScopeTenantOnly }},
		{"tenant route with platform data scope", func(r *Route) { r.Scope = ScopeTenant; r.DataScope = DataScopePlatform }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			Routes = append([]Route(nil), original...)
			tc.mutate(&Routes[0])
			if err := Validate(); err == nil {
				t.Fatal("malformed permission coordinate must fail validation")
			}
		})
	}
}

// TestPermissionIsIndependentOfRouteID 证明权限坐标是显式声明，不是 ID 派生：
// 复制一条 route 只改 ID，权限坐标必须原样保留。
func TestPermissionIsIndependentOfRouteID(t *testing.T) {
	original, ok := RouteByID("setMembershipStatus")
	if !ok {
		t.Fatal("route setMembershipStatus not declared")
	}
	renamed := original
	renamed.ID = "setMembershipStateV2"
	if renamed.Permission() != original.Permission() {
		t.Fatalf("renaming route changed permission: %+v != %+v", renamed.Permission(), original.Permission())
	}
	if original.Permission().Resource == "" || original.Permission().Action == "" {
		t.Fatal("permission coordinates must be declared explicitly")
	}
}

func TestRouteForAndDataScopeCounts(t *testing.T) {
	counts := map[DataScope]int{}
	for _, route := range Routes {
		counts[route.DataScope]++
		got, ok := RouteFor(string(route.Method), route.Path)
		if !ok || got.ID != route.ID || got.DataScope != route.DataScope {
			t.Fatalf("RouteFor(%s, %s) = %+v ok=%v, want %+v", route.Method, route.Path, got, ok, route)
		}
	}
	if counts[DataScopePlatform] != 7 || counts[DataScopeOrgScoped] != 19 || counts[DataScopeTenantOnly] != 75 {
		t.Fatalf("data scope counts = %+v, want platform=7 org_scoped=19 tenant_only=75", counts)
	}
	if _, ok := RouteFor(string(MethodGet), "/api/v1/not-declared"); ok {
		t.Fatal("undeclared route must fail closed")
	}
}

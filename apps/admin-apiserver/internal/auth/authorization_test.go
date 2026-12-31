package auth_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	adminauth "github.com/iam-platform/iam/apps/admin-apiserver/internal/auth"
	"github.com/iam-platform/iam/packages/go/domain"
	authpb "github.com/iam-platform/iam/packages/go/proto"
)

func TestMiddlewareBindsOrgBeforeDownstream(t *testing.T) {
	for _, tc := range []struct {
		name, route, path, header, wantOrg string
	}{
		{"org detail", "/api/v1/orgs/:id", "/api/v1/orgs/org_path", "org_header", "org_path"},
		{"org members", "/api/v1/orgs/:id/users", "/api/v1/orgs/org_path/users", "org_header", "org_path"},
		{"org export", "/api/v1/orgs/:id/users/export", "/api/v1/orgs/org_path/users/export", "org_header", "org_path"},
		{"header selector", "/api/v1/users/:id", "/api/v1/users/u2", "  org_header  ", "org_header"},
		{"list selector", "/api/v1/orgs", "/api/v1/orgs", "org_header", "org_header"},
		{"tenant scope", "/api/v1/users/:id", "/api/v1/users/u2", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := &fakeAuthorizer{resp: &authpb.AuthorizeResponse{
				Allowed: true, TenantId: "approved_target", UserId: "verified_user",
				IdentityTenantId: "platform", PlatformAuthority: true,
				Roles: []string{"operator"}, PolicyVersion: 7,
			}}
			gin.SetMode(gin.TestMode)
			e := gin.New()
			e.Use(adminauth.New(v).Handler())
			visited := false
			// This represents the data scope gate, which must see complete context
			// immediately after the single authorization middleware.
			e.Use(func(c *gin.Context) {
				visited = true
				ctx := c.Request.Context()
				org, _ := domain.OrgIDFromContext(ctx)
				tenant, _ := domain.TenantIDFromContext(ctx)
				user, _ := domain.UserIDFromContext(ctx)
				identityTenant, _ := domain.IdentityTenantIDFromContext(ctx)
				if org != tc.wantOrg || tenant != "approved_target" || user != "verified_user" ||
					identityTenant != "platform" || !domain.HasPlatformAuthority(ctx) {
					t.Fatalf("context org=%q tenant=%q user=%q identity=%q platform=%v",
						org, tenant, user, identityTenant, domain.HasPlatformAuthority(ctx))
				}
				if c.GetString(adminauth.CtxUserID) != user || c.GetString(adminauth.CtxIdentityTenantID) != identityTenant ||
					!c.GetBool(adminauth.CtxPlatformAuthority) || c.GetInt64(adminauth.CtxPolicyVersion) != 7 {
					t.Fatal("Gin context does not match authoritative identity")
				}
				c.Next()
			})
			e.GET(tc.route, func(c *gin.Context) { c.Status(http.StatusOK) })
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.Header.Set("Authorization", "Bearer signed-jwt")
			req.Header.Set("X-Org-ID", tc.header)
			req.Header.Set("X-Tenant-ID", "candidate_target")
			// Previously bound values must not survive the authoritative decision.
			ctx := domain.WithOrg(domain.WithUser(req.Context(), "spoofed_user"), "stale_org")
			req = req.WithContext(domain.WithTenant(ctx, "spoofed_tenant"))
			w := httptest.NewRecorder()
			e.ServeHTTP(w, req)
			if w.Code != http.StatusOK || !visited || v.calls != 1 {
				t.Fatalf("status=%d downstream=%v calls=%d body=%s", w.Code, visited, v.calls, w.Body.String())
			}
			if v.gotReq.GetOrgId() != tc.wantOrg || v.gotReq.GetTenantId() != "candidate_target" {
				t.Fatalf("Authorize target = %+v", v.gotReq)
			}
		})
	}
}

func TestMiddlewarePassesTrustedAttributesInSingleHop(t *testing.T) {
	v := &fakeAuthorizer{resp: allowedResp("tenant_admin")}
	gin.SetMode(gin.TestMode)
	e := gin.New()
	e.Use(adminauth.New(v).Handler())
	e.GET("/api/v1/users/:id", func(c *gin.Context) { c.Status(http.StatusOK) })
	req := httptest.NewRequest(http.MethodGet, "/api/v1/users/u2?limit=10", nil)
	req.RemoteAddr = "192.0.2.10:1234"
	req.Header.Set("Authorization", "Bearer jwt")
	req.Header.Set("X-Resource-Owner", "u1")
	req.Header.Set("X-Tenant-ID", "spoofed")
	req.Header.Set("X-Org-ID", "org1")
	req.Header["X-Example"] = []string{"first", "second"}
	w := httptest.NewRecorder()
	e.ServeHTTP(w, req)
	if w.Code != http.StatusOK || v.calls != 1 {
		t.Fatalf("status=%d calls=%d body=%s", w.Code, v.calls, w.Body.String())
	}
	for key, want := range map[string]string{
		"request.path": "/api/v1/users/u2", "request.method": "get", "env.remote_ip": "192.0.2.10",
		"resource.owner_id": "u2", "request.owner_claim": "u1", "headers.x_tenant_id": "spoofed",
		"headers.x_org_id": "org1", "headers.authorization": "Bearer jwt", "headers.x_example": "first",
	} {
		if got := v.gotReq.GetAttrs()[key]; got != want {
			t.Errorf("attribute %q = %q, want %q", key, got, want)
		}
	}
	if v.gotReq.GetPermissionResource() != "user:read" || v.gotReq.GetPermissionAction() != "read" {
		t.Fatalf("permission = %+v", v.gotReq)
	}
}

func TestMiddlewareRejectsBeforeDownstream(t *testing.T) {
	for _, tc := range []struct {
		name   string
		resp   *authpb.AuthorizeResponse
		err    error
		status int
	}{
		{"denied superadmin", &authpb.AuthorizeResponse{UserId: "u1", TenantId: "t1", Roles: []string{adminauth.RoleSuperAdmin}}, nil, http.StatusForbidden},
		{"missing user", &authpb.AuthorizeResponse{Allowed: true, TenantId: "t1"}, nil, http.StatusUnauthorized},
		{"missing tenant", &authpb.AuthorizeResponse{Allowed: true, UserId: "u1"}, nil, http.StatusUnauthorized},
		{"nil response", nil, nil, http.StatusUnauthorized},
		{"error despite allow", &authpb.AuthorizeResponse{Allowed: true, UserId: "u1", TenantId: "t1", ErrorCode: "FORBIDDEN"}, nil, http.StatusForbidden},
		{"transport error", allowedResp(), errors.New("unavailable"), http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := &fakeAuthorizer{resp: tc.resp, err: tc.err}
			gin.SetMode(gin.TestMode)
			e := gin.New()
			e.Use(adminauth.New(v).Handler())
			e.Use(func(c *gin.Context) { t.Fatal("rejected request reached downstream") })
			e.GET("/api/v1/users/:id", func(c *gin.Context) { c.Status(http.StatusOK) })
			req := httptest.NewRequest(http.MethodGet, "/api/v1/users/u2", nil)
			req.Header.Set("Authorization", "Bearer jwt")
			req.Header.Set("X-Org-ID", "org1")
			w := httptest.NewRecorder()
			e.ServeHTTP(w, req)
			if w.Code != tc.status || v.calls != 1 {
				t.Fatalf("status=%d calls=%d body=%s", w.Code, v.calls, w.Body.String())
			}
		})
	}
}

func TestMiddlewareRejectsUndeclaredRouteWithoutRPC(t *testing.T) {
	v := &fakeAuthorizer{resp: allowedResp()}
	gin.SetMode(gin.TestMode)
	e := gin.New()
	e.Use(adminauth.New(v).Handler())
	e.GET("/undeclared", func(c *gin.Context) { t.Fatal("undeclared route reached handler") })
	req := httptest.NewRequest(http.MethodGet, "/undeclared", nil)
	req.Header.Set("Authorization", "Bearer jwt")
	w := httptest.NewRecorder()
	e.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || v.calls != 0 {
		t.Fatalf("status=%d calls=%d body=%s", w.Code, v.calls, w.Body.String())
	}
}

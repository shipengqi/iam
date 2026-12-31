package handler_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/admincontract"
)

type failingScopeResolver struct{ err error }

func (f failingScopeResolver) ResolveContext(context.Context, string, string) (datascope.Scope, error) {
	return datascope.Scope{}, f.err
}
func (f failingScopeResolver) Resolve(context.Context, string, string, string) (datascope.Scope, error) {
	return datascope.Scope{}, f.err
}

func fillRoutePath(template string) string {
	parts := strings.Split(template, "/")
	for i, p := range parts {
		if strings.HasPrefix(p, ":") {
			parts[i] = "sample_" + strings.TrimPrefix(p, ":")
		}
	}
	return strings.Join(parts, "/")
}

// TestEveryTenantOnlyRouteRejectsOrgScopedCaller is the table-driven matrix
// over every DataScopeTenantOnly route in admincontract.Routes (ADR-0015):
// an organization-scoped caller carrying X-Org-ID must receive 403 FORBIDDEN
// at the mandatory seam before reaching any handler or repository.
func TestEveryTenantOnlyRouteRejectsOrgScopedCaller(t *testing.T) {
	scoped := orgOnlyScope{orgs: map[string]bool{"org_a": true}}
	deps := fullRouterDeps(nil, nil, nil, nil, nil)
	deps.Scopes = scoped
	deps.Before = []gin.HandlerFunc{func(c *gin.Context) {
		c.Request = c.Request.WithContext(domain.WithUser(c.Request.Context(), "org_admin"))
		c.Next()
	}}
	router := handler.NewRouter(deps)

	checked := 0
	for _, route := range admincontract.Routes {
		if route.DataScope != admincontract.DataScopeTenantOnly {
			continue
		}
		checked++
		t.Run(route.ID, func(t *testing.T) {
			body := ""
			if route.Method == admincontract.MethodPost || route.Method == admincontract.MethodPut || route.Method == admincontract.MethodPatch {
				body = "{}"
			}
			w := doJSONWithOrg(t, router, string(route.Method), fillRoutePath(route.Path), body, "t_scope", "org_a")
			if w.Code != http.StatusForbidden {
				t.Fatalf("%s (%s %s): status = %d, want 403; body = %s",
					route.ID, route.Method, route.Path, w.Code, w.Body.String())
			}
		})
	}
	if checked != 75 {
		t.Fatalf("checked %d TenantOnly routes, want 75", checked)
	}
}

// TestScopeMiddlewareErrorSemantics verifies unified 403 (subject missing) vs
// 503 (authoritative policy store unavailable) across the mandatory seam.
func TestScopeMiddlewareErrorSemantics(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      error
		wantCode int
	}{
		{"missing subject fails 403", datascope.ErrSubjectMissing, http.StatusForbidden},
		{"store unavailable fails 503", errors.New("postgres down"), http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deps := fullRouterDeps(nil, nil, nil, nil, nil)
			deps.Scopes = failingScopeResolver{err: tc.err}
			router := handler.NewRouter(deps)
			w := doJSON(t, router, http.MethodGet, "/api/v1/apps", "", "t_scope")
			if w.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d; body = %s", w.Code, tc.wantCode, w.Body.String())
			}
		})
	}
}

// TestPlatformAuthorityCrossesTenantOnlySeam proves an auth-service-verified
// PlatformAuthority projects to TenantWide on the target tenant even when the
// platform operator holds zero ordinary role bindings in that tenant.
func TestPlatformAuthorityCrossesTenantOnlySeam(t *testing.T) {
	tokens := &fakeSCIMTokenRepo{tokens: map[string]*domain.SCIMToken{}}
	userRepo := repository.NewMemoryUserRepository()
	userSvc := newUserSvcForTest(userRepo, repository.NewMemoryOrgRepository())
	emptyTenantScope := orgOnlyScope{orgs: map[string]bool{}}

	build := func(platform bool) http.Handler {
		deps := fullRouterDeps(nil, nil, userSvc, nil, userRepo)
		deps.Scopes = emptyTenantScope
		deps.SCIMTokenSvc = service.NewSCIMTokenService(tokens, userSvc, emptyTenantScope)
		deps.Before = []gin.HandlerFunc{func(c *gin.Context) {
			ctx := domain.WithUser(c.Request.Context(), "platform_op")
			ctx = domain.WithPlatformAuthority(ctx, platform)
			c.Request = c.Request.WithContext(ctx)
			c.Next()
		}}
		return handler.NewRouter(deps)
	}

	w := doJSON(t, build(false), http.MethodGet, "/api/v1/scim-tokens", "", "t_business")
	if w.Code != http.StatusForbidden {
		t.Fatalf("without platform authority: status = %d, want 403", w.Code)
	}

	w = doJSON(t, build(true), http.MethodGet, "/api/v1/scim-tokens", "", "t_business")
	if w.Code != http.StatusOK {
		t.Fatalf("with platform authority: status = %d, want 200; body = %s", w.Code, w.Body.String())
	}
}

// TestOrgScopedMemberViewHidesAuthSecurityFieldsAtHTTP verifies D1 §3 & ADR-0015
// through the HTTP surface: org-scoped member reads omit locked_until,
// email_verified_at and last_login_at (and do not invoke lockout RPC), whereas
// tenant-wide reads expose them.
func TestOrgScopedMemberViewHidesAuthSecurityFieldsAtHTTP(t *testing.T) {
	userRepo := repository.NewMemoryUserRepository()
	orgRepo := repository.NewMemoryOrgRepository()
	now := time.Now().UTC().Truncate(time.Second)
	until := now.Add(time.Hour)
	u := &domain.User{
		ID: "u_sec", TenantID: "t_1", Username: "sec", DisplayName: "Sec",
		Email: "sec@example.com", Status: domain.AccountActive,
		EmailVerifiedAt: &now, LastLoginAt: &now,
	}
	if err := userRepo.Create(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	members := testsupport.NewMemberStore(userRepo)
	if err := members.AddMembership(context.Background(), datascope.Scope{TenantWide: true}, u.ID, "org_a"); err != nil {
		t.Fatal(err)
	}

	// Org-scoped router with a failing lockout reader proves lockout RPC is not even called.
	failingLockout := &suppliedLockouts{err: errors.New("lockout must not be queried for org-scoped read")}
	orgUserSvc := newUserSvcForTest(userRepo, orgRepo)
	orgScope := orgOnlyScope{orgs: map[string]bool{"org_a": true}}
	orgDeps := fullRouterDeps(nil, nil, orgUserSvc, orgRepo, userRepo)
	orgDeps.Scopes = orgScope
	orgDeps.MemberSvc = service.NewMemberService(members, orgScope, failingLockout)
	orgRouter := handler.NewRouter(orgDeps)

	for _, path := range []string{"/api/v1/users", "/api/v1/users/" + u.ID, "/api/v1/users/export", "/api/v1/orgs/org_a/users", "/api/v1/orgs/org_a/users/export"} {
		w := doJSONWithOrg(t, orgRouter, http.MethodGet, path, "", "t_1", "org_a")
		if w.Code != http.StatusOK {
			t.Fatalf("org-scoped %s: status = %d, want 200; body = %s", path, w.Code, w.Body.String())
		}
		view := extractMemberViewMap(t, path, w)
		for _, secretKey := range []string{"locked_until", "email_verified_at", "last_login_at"} {
			if _, present := view[secretKey]; present {
				t.Fatalf("org-scoped %s leaked %q: %s", path, secretKey, w.Body.String())
			}
		}
	}

	// Tenant-wide router still exposes all three security fields.
	okLockout := &suppliedLockouts{until: &until}
	wideUserSvc := newUserSvcForTest(userRepo, orgRepo)
	wideDeps := fullRouterDeps(nil, nil, wideUserSvc, orgRepo, userRepo)
	wideDeps.MemberSvc = service.NewMemberService(members, testsupport.TenantWideScope{}, okLockout)
	wideRouter := handler.NewRouter(wideDeps)

	w := doJSON(t, wideRouter, http.MethodGet, "/api/v1/users/"+u.ID, "", "t_1")
	if w.Code != http.StatusOK {
		t.Fatalf("tenant-wide getUser: status = %d; body = %s", w.Code, w.Body.String())
	}
	view := extractMemberViewMap(t, "/api/v1/users/"+u.ID, w)
	for _, key := range []string{"locked_until", "email_verified_at", "last_login_at"} {
		if view[key] == nil {
			t.Fatalf("tenant-wide getUser missing %q: %s", key, w.Body.String())
		}
	}
}

func extractMemberViewMap(t *testing.T, path string, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var env struct{ Data json.RawMessage }
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if path == "/api/v1/users" || strings.HasSuffix(path, "/export") || strings.HasPrefix(path, "/api/v1/orgs/") {
		var page struct {
			Items []map[string]any `json:"items"`
		}
		if err := json.Unmarshal(env.Data, &page); err != nil || len(page.Items) == 0 {
			t.Fatalf("unexpected page: %s (%v)", w.Body.String(), err)
		}
		return page.Items[0]
	}
	var view map[string]any
	if err := json.Unmarshal(env.Data, &view); err != nil {
		t.Fatal(err)
	}
	return view
}

// TestOrgScopedListAndDescendantsAtHTTP verifies listOrgs and descendantsOrg
// filter organizations by authorized scope through the HTTP surface.
func TestOrgScopedListAndDescendantsAtHTTP(t *testing.T) {
	orgRepo := repository.NewMemoryOrgRepository()
	wideOrgSvc := service.NewOrgService(orgRepo, testsupport.NoopUnitOfWork{}, testsupport.TenantWideScope{})
	ctx := domain.WithTenant(context.Background(), "t_1")
	a, _ := wideOrgSvc.Create(ctx, service.OrgCreateInput{Name: "A", Code: "a"})
	a1, _ := wideOrgSvc.Create(ctx, service.OrgCreateInput{ParentID: a.ID, Name: "A1", Code: "a1"})
	_, _ = wideOrgSvc.Create(ctx, service.OrgCreateInput{Name: "B", Code: "b"})

	scope := orgOnlyScope{orgs: map[string]bool{a.ID: true}}
	deps := fullRouterDeps(nil, service.NewOrgService(orgRepo, testsupport.NoopUnitOfWork{}, scope), nil, orgRepo, nil)
	deps.Scopes = scope
	router := handler.NewRouter(deps)

	w := doJSONWithOrg(t, router, http.MethodGet, "/api/v1/orgs", "", "t_1", a.ID)
	if w.Code != http.StatusOK {
		t.Fatalf("listOrgs status = %d; body = %s", w.Code, w.Body.String())
	}
	var listResp struct {
		Data []domain.Org `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Data) != 1 || listResp.Data[0].ID != a.ID {
		t.Fatalf("listOrgs = %+v, want only [%s]", listResp.Data, a.ID)
	}

	w = doJSONWithOrg(t, router, http.MethodGet, "/api/v1/orgs/"+a.ID+"/descendants", "", "t_1", a.ID)
	if w.Code != http.StatusOK {
		t.Fatalf("descendantsOrg status = %d; body = %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Data) != 1 || listResp.Data[0].ID != a.ID {
		t.Fatalf("non-inheriting descendantsOrg leaked child %s: %+v", a1.ID, listResp.Data)
	}
}

package auth_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	adminauth "github.com/iam-platform/iam/apps/admin-apiserver/internal/auth"
	"github.com/iam-platform/iam/packages/go/domain"
)

type checkCall struct {
	tenantID, subject, orgID, resource, action string
}

type fakeChecker struct {
	allow bool
	err   error
	calls []checkCall
}

func (f *fakeChecker) CheckInOrg(_ context.Context, tenantID, subject, orgID, resource, action string) (bool, error) {
	f.calls = append(f.calls, checkCall{tenantID, subject, orgID, resource, action})
	return f.allow, f.err
}

func newRBACEngine(checker adminauth.PermissionChecker, roles ...string) *gin.Engine {
	gin.SetMode(gin.TestMode)
	e := gin.New()
	e.Use(func(c *gin.Context) {
		ctx := domain.WithTenant(domain.WithUser(context.Background(), "u1"), "t_1")
		c.Request = c.Request.WithContext(ctx)
		c.Set(adminauth.CtxUserID, "u1")
		c.Set(adminauth.CtxRoles, roles)
		c.Next()
	})
	e.Use(adminauth.RequireOrgPermission(checker))
	e.GET("/api/v1/orgs/:id", func(c *gin.Context) { c.Status(http.StatusOK) })
	return e
}

func TestRequireOrgPermissionAllowsAndInjectsOrg(t *testing.T) {
	checker := &fakeChecker{allow: true}
	e := newRBACEngine(checker)
	w := httptest.NewRecorder()
	e.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/orgs/org_child", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if len(checker.calls) != 1 {
		t.Fatalf("checker calls = %d", len(checker.calls))
	}
	call := checker.calls[0]
	if call.tenantID != "t_1" || call.subject != "u1" || call.orgID != "org_child" ||
		call.resource != "/api/v1/orgs/:id" || call.action != "get" {
		t.Fatalf("check call = %+v", call)
	}
}

func TestRequireOrgPermissionHeaderOverridesPathOrg(t *testing.T) {
	checker := &fakeChecker{allow: true}
	e := newRBACEngine(checker)
	req := httptest.NewRequest("GET", "/api/v1/orgs/org_child", nil)
	req.Header.Set("X-Org-ID", "org_header")
	w := httptest.NewRecorder()
	e.ServeHTTP(w, req)
	if w.Code != http.StatusOK || checker.calls[0].orgID != "org_header" {
		t.Fatalf("status = %d, call = %+v", w.Code, checker.calls)
	}
}

func TestRequireOrgPermissionDeniesAndFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name    string
		checker *fakeChecker
	}{
		{"denied", &fakeChecker{allow: false}},
		{"error", &fakeChecker{allow: true, err: errors.New("store down")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newRBACEngine(tc.checker)
			w := httptest.NewRecorder()
			e.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/orgs/org_child", nil))
			if w.Code != http.StatusForbidden {
				t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestB2RequireOrgPermissionBusinessSuperadminHasNoBypass(t *testing.T) {
	checker := &fakeChecker{allow: false}
	e := newRBACEngine(checker, adminauth.RoleSuperAdmin)
	w := httptest.NewRecorder()
	e.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/orgs/org_child", nil))
	if w.Code != http.StatusForbidden || len(checker.calls) != 1 {
		t.Fatalf("status = %d, calls = %+v", w.Code, checker.calls)
	}
}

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

type abacCall struct {
	tenantID, subject, orgID, resource, action string
	attrs                                      map[string]any
}

type fakeABACChecker struct {
	allow bool
	err   error
	calls []abacCall
}

func (f *fakeABACChecker) CheckWithAttributes(_ context.Context, tenantID, subject, orgID, resource, action string, attrs map[string]any) (bool, error) {
	f.calls = append(f.calls, abacCall{tenantID, subject, orgID, resource, action, attrs})
	return f.allow, f.err
}

func newABACEngine(checker adminauth.AttributeChecker, roles ...string) *gin.Engine {
	gin.SetMode(gin.TestMode)
	e := gin.New()
	e.Use(func(c *gin.Context) {
		ctx := domain.WithTenant(domain.WithUser(context.Background(), "u1"), "t_1")
		c.Request = c.Request.WithContext(ctx)
		c.Set(adminauth.CtxUserID, "u1")
		c.Set(adminauth.CtxRoles, roles)
		c.Next()
	})
	e.Use(adminauth.RequireABACPermission(checker))
	e.GET("/api/v1/users/:id", func(c *gin.Context) { c.Status(http.StatusOK) })
	return e
}

func TestRequireABACPermissionPassesRequestAttributes(t *testing.T) {
	checker := &fakeABACChecker{allow: true}
	e := newABACEngine(checker)
	req := httptest.NewRequest("GET", "/api/v1/users/u2", nil)
	req.Header.Set("X-Resource-Owner", "u1")
	req.Header.Set("X-Tenant-ID", "spoofed")
	w := httptest.NewRecorder()
	e.ServeHTTP(w, req)
	if w.Code != http.StatusOK || len(checker.calls) != 1 {
		t.Fatalf("status = %d, calls = %+v", w.Code, checker.calls)
	}
	call := checker.calls[0]
	if call.tenantID != "t_1" || call.subject != "u1" || call.resource != "/api/v1/users/:id" || call.action != "get" {
		t.Fatalf("check call = %+v", call)
	}
	if call.attrs["resource.owner_id"] != "u2" || call.attrs["request.owner_claim"] != "u1" || call.attrs["request.path"] != "/api/v1/users/u2" {
		t.Fatalf("attrs = %+v", call.attrs)
	}
	headers := call.attrs["headers"].(map[string]any)
	if headers["x_tenant_id"] != "spoofed" {
		t.Fatalf("headers = %+v", headers)
	}
}

func TestRequireABACPermissionDenyAndSuperadmin(t *testing.T) {
	denied := newABACEngine(&fakeABACChecker{allow: false})
	w := httptest.NewRecorder()
	denied.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/users/u2", nil))
	if w.Code != http.StatusForbidden {
		t.Fatalf("deny status = %d", w.Code)
	}

	failing := newABACEngine(&fakeABACChecker{allow: true, err: errors.New("store down")})
	w = httptest.NewRecorder()
	failing.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/users/u2", nil))
	if w.Code != http.StatusForbidden {
		t.Fatalf("fail-closed status = %d", w.Code)
	}

	checker := &fakeABACChecker{allow: false}
	admin := newABACEngine(checker, adminauth.RoleSuperAdmin)
	w = httptest.NewRecorder()
	admin.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/users/u2", nil))
	if w.Code != http.StatusForbidden || len(checker.calls) != 1 {
		t.Fatalf("superadmin status = %d, calls = %+v", w.Code, checker.calls)
	}
}

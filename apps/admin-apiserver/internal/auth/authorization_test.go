package auth_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	adminauth "github.com/iam-platform/iam/apps/admin-apiserver/internal/auth"
	"github.com/iam-platform/iam/packages/go/domain"
)

// dualChecker 同时实现组织维度与属性维度，用于验证 intent 分流只调用其中一种。
type dualChecker struct {
	allow     bool
	orgCalls  []checkCall
	attrCalls []abacCall
}

func (d *dualChecker) CheckInOrg(_ context.Context, tenantID, subject, orgID, resource, action string) (bool, error) {
	d.orgCalls = append(d.orgCalls, checkCall{tenantID, subject, orgID, resource, action})
	return d.allow, nil
}

func (d *dualChecker) CheckWithAttributes(_ context.Context, tenantID, subject, orgID, resource, action string, attrs map[string]any) (bool, error) {
	d.attrCalls = append(d.attrCalls, abacCall{tenantID, subject, orgID, resource, action, attrs})
	return d.allow, nil
}

func newIntentEngine(checker adminauth.Authorizer, intent adminauth.AuthorizationIntent) *gin.Engine {
	gin.SetMode(gin.TestMode)
	e := gin.New()
	e.Use(func(c *gin.Context) {
		ctx := domain.WithTenant(domain.WithUser(context.Background(), "u1"), "t_1")
		c.Request = c.Request.WithContext(ctx)
		c.Set(adminauth.CtxUserID, "u1")
		c.Next()
	})
	e.Use(adminauth.RequireAuthorization(checker, intent))
	e.GET("/api/v1/users/:id", func(c *gin.Context) { c.Status(http.StatusOK) })
	return e
}

func TestRequireAuthorizationDispatchesByIntent(t *testing.T) {
	for _, tc := range []struct {
		name   string
		intent adminauth.AuthorizationIntent
	}{
		{"org-only", adminauth.IntentOrgOnly},
		{"attributes", adminauth.IntentAttributes},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checker := &dualChecker{allow: true}
			w := httptest.NewRecorder()
			newIntentEngine(checker, tc.intent).ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/users/u2", nil))
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d", w.Code)
			}
			if tc.intent == adminauth.IntentOrgOnly {
				if len(checker.orgCalls) != 1 || len(checker.attrCalls) != 0 {
					t.Fatalf("org-only intent must call CheckInOrg exactly once: org=%d attr=%d",
						len(checker.orgCalls), len(checker.attrCalls))
				}
				return
			}
			if len(checker.attrCalls) != 1 || len(checker.orgCalls) != 0 {
				t.Fatalf("attribute intent must call CheckWithAttributes exactly once: org=%d attr=%d",
					len(checker.orgCalls), len(checker.attrCalls))
			}
			if checker.attrCalls[0].attrs["request.path"] != "/api/v1/users/u2" {
				t.Fatalf("attrs not populated: %+v", checker.attrCalls[0].attrs)
			}
		})
	}
}

// 未知 intent 必须走属性维度（多判不放过），不能退化为只做组织判定。
func TestRequireAuthorizationUnknownIntentFailsClosed(t *testing.T) {
	checker := &dualChecker{allow: true}
	w := httptest.NewRecorder()
	newIntentEngine(checker, adminauth.AuthorizationIntent(99)).ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/users/u2", nil))
	if w.Code != http.StatusOK || len(checker.attrCalls) != 1 || len(checker.orgCalls) != 0 {
		t.Fatalf("status = %d, org=%d attr=%d", w.Code, len(checker.orgCalls), len(checker.attrCalls))
	}
}

// 同一份编排下，两种意图的 org 解析优先级必须一致（头 > :org_id > /api/v1/orgs/:id）。
func TestAuthorizationSharesOrgResolutionAcrossIntents(t *testing.T) {
	gin.SetMode(gin.TestMode)
	build := func(mw gin.HandlerFunc) *gin.Engine {
		e := gin.New()
		e.Use(func(c *gin.Context) {
			ctx := domain.WithTenant(domain.WithUser(context.Background(), "u1"), "t_1")
			c.Request = c.Request.WithContext(ctx)
			c.Set(adminauth.CtxUserID, "u1")
			c.Next()
		})
		e.Use(mw)
		e.GET("/api/v1/orgs/:id/users", func(c *gin.Context) { c.Status(http.StatusOK) })
		return e
	}
	for _, tc := range []struct {
		name string
		mw   func(*dualChecker) gin.HandlerFunc
	}{
		{"org-only", func(d *dualChecker) gin.HandlerFunc { return adminauth.RequireOrgPermission(d) }},
		{"attributes", func(d *dualChecker) gin.HandlerFunc { return adminauth.RequireABACPermission(d) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checker := &dualChecker{allow: true}
			req := httptest.NewRequest("GET", "/api/v1/orgs/org_path/users", nil)
			req.Header.Set("X-Org-ID", "org_header")
			w := httptest.NewRecorder()
			build(tc.mw(checker)).ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d", w.Code)
			}
			got := ""
			if len(checker.orgCalls) == 1 {
				got = checker.orgCalls[0].orgID
			} else if len(checker.attrCalls) == 1 {
				got = checker.attrCalls[0].orgID
			}
			if got != "org_path" {
				t.Fatalf("org id = %q, want trusted path target", got)
			}
		})
	}
}

package handler_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"
	adminauth "github.com/iam-platform/iam/apps/admin-apiserver/internal/auth"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/rbac"
)

// 非法分页参数必须显式 400，而不是静默回退默认值。
func TestListEndpointsRejectInvalidPagination(t *testing.T) {
	router := newTestRouter()
	cases := []struct {
		path     string
		tenantID string
	}{
		{"/api/v1/users?limit=abc", "t_1"},
		{"/api/v1/users?limit=0", "t_1"},
		{"/api/v1/users?limit=201", "t_1"},
		{"/api/v1/users?offset=-1", "t_1"},
		{"/api/v1/orgs?limit=201", "t_1"},
		{"/api/v1/tenants?limit=101", ""},
	}
	for _, tc := range cases {
		w := doJSON(t, router, http.MethodGet, tc.path, "", tc.tenantID)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s: status=%d want 400 body=%s", tc.path, w.Code, w.Body.String())
		}
		var env response.ErrorEnvelope
		if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
			t.Fatalf("%s: decode: %v", tc.path, err)
		}
		if env.Error.Code != response.CodeValidation {
			t.Fatalf("%s: code=%q want %q", tc.path, env.Error.Code, response.CodeValidation)
		}
	}
}

// 合法边界值仍应放行（租户上限 100、用户上限 200）。
func TestListEndpointsAcceptBoundaryPagination(t *testing.T) {
	router := newTestRouter()
	for _, tc := range []struct {
		path     string
		tenantID string
	}{
		{"/api/v1/users?offset=0&limit=200", "t_1"},
		{"/api/v1/orgs?offset=0&limit=200", "t_1"},
		{"/api/v1/tenants?offset=0&limit=100", ""},
	} {
		w := doJSON(t, router, http.MethodGet, tc.path, "", tc.tenantID)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status=%d body=%s", tc.path, w.Code, w.Body.String())
		}
	}
}

// 守卫：ABAC 写端点必须经 service 做校验与规范化。
func TestABACCreateIsNormalizedByService(t *testing.T) {
	gin.SetMode(gin.TestMode)
	repo := repository.NewMemoryABACPolicyStore()
	engine := rbac.New(&abacTestStore{MemoryABACPolicyStore: repo})
	deps := fullRouterDeps(nil, nil, nil, nil, nil)
	deps.ABACSvc = service.NewABACService(repo, nil)
	deps.ABACChecker = engine
	deps.Before = []gin.HandlerFunc{func(c *gin.Context) {
		ctx := domain.WithTenant(domain.WithUser(c.Request.Context(), "u1"), "t_abac")
		c.Request = c.Request.WithContext(ctx)
		c.Set(adminauth.CtxUserID, "u1")
		c.Set(adminauth.CtxRoles, []string{adminauth.RoleSuperAdmin})
		c.Next()
	}}
	router := handler.NewRouter(deps)

	w := abacRequest(router, http.MethodPost, "/api/v1/abac-policies",
		`{"name":"  owner-get  ","effect":"ALLOW","resource":" /api/v1/orders/* ","action":" get ","priority":10}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: status=%d body=%s", w.Code, w.Body.String())
	}
	var created struct {
		Data struct {
			ID       string `json:"id"`
			Name     string `json:"name"`
			Effect   string `json:"effect"`
			Resource string `json:"resource"`
			Action   string `json:"action"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Data.Effect != "allow" || created.Data.Action != "get" ||
		created.Data.Name != "owner-get" || created.Data.Resource != "/api/v1/orders/*" {
		t.Fatalf("service normalization not applied: %s", w.Body.String())
	}

	w = abacRequest(router, http.MethodGet, "/api/v1/abac-policies?limit=201", "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("abac pagination: status=%d want 400 body=%s", w.Code, w.Body.String())
	}
}

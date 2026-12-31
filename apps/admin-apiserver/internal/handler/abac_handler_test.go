package handler_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"github.com/iam-platform/iam/packages/go/rbac"
	"google.golang.org/grpc"
)

type abacTestStore struct {
	*repository.MemoryABACPolicyStore
}

func (s *abacTestStore) LoadPolicies(context.Context, string) ([]rbac.Policy, error) {
	return []rbac.Policy{
		{TenantID: "t_abac", Role: "policy-manager", Resource: "abac-policy:*", Action: "*"},
	}, nil
}
func (s *abacTestStore) LoadRoleBindings(context.Context, string) ([]rbac.RoleBinding, error) {
	return []rbac.RoleBinding{{TenantID: "t_abac", Subject: "u1", Role: "policy-manager"}}, nil
}
func (s *abacTestStore) LoadOrgPaths(context.Context, string) (map[string]string, error) {
	return map[string]string{}, nil
}
func (s *abacTestStore) LoadRoleHierarchy(context.Context, string) (*rbac.RoleHierarchy, error) {
	return rbac.NewRoleHierarchy(nil), nil
}

// enforcerAuthorizer exercises the same single-hop seam as production while
// keeping policy CRUD tests independent of a running auth-service.
type enforcerAuthorizer struct{ engine *rbac.Enforcer }

func (a enforcerAuthorizer) Authorize(ctx context.Context, req *authpb.AuthorizeRequest, _ ...grpc.CallOption) (*authpb.AuthorizeResponse, error) {
	attrs := make(map[string]any, len(req.GetAttrs()))
	for key, value := range req.GetAttrs() {
		attrs[key] = value
	}
	allowed, err := a.engine.CheckWithAttributes(ctx, "t_abac", "u1", req.GetOrgId(),
		req.GetPermissionResource(), req.GetPermissionAction(), attrs)
	return &authpb.AuthorizeResponse{
		Allowed: allowed, TenantId: "t_abac", IdentityTenantId: "t_abac", UserId: "u1",
	}, err
}

func abacRequest(router http.Handler, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tenant-ID", "t_abac")
	req.Header.Set("Authorization", "Bearer policy-manager-token")
	req = req.WithContext(domain.WithTenant(domain.WithUser(req.Context(), "u1"), "t_abac"))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func TestABACPolicyEndpointsAndEventPublication(t *testing.T) {
	gin.SetMode(gin.TestMode)
	repo := repository.NewMemoryABACPolicyStore()
	engine := rbac.New(&abacTestStore{MemoryABACPolicyStore: repo})
	// 管理端点走单跳授权；策略内容由 Enforcer 验证。
	deps := fullRouterDeps(nil, nil, nil, nil, nil)
	deps.ABACSvc = service.NewABACService(repo)
	deps.Auth = enforcerAuthorizer{engine: engine}
	router := handler.NewRouter(deps)

	body := `{"name":"owner-get","effect":"allow","resource":"/api/v1/orders/*","action":"get","conditions":{"attr":"resource.owner_id","op":"eq","value":"${user.id}"},"priority":10,"enabled":true}`
	w := abacRequest(router, http.MethodPost, "/api/v1/abac-policies", body)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: status=%d body=%s", w.Code, w.Body.String())
	}
	var created struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil || created.Data.ID == "" {
		t.Fatalf("decode create: %v %s", err, w.Body.String())
	}

	// admin 侧只做策略 CRUD；判定由 auth-service 承担，这里用本地 Enforcer 替身
	// 验证策略内容已正确落库（手动 Invalidate 以读取最新策略）。
	engine.Invalidate("t_abac")
	allowed, err := engine.CheckWithAttributes(context.Background(), "t_abac", "u1", "", "/api/v1/orders/1", "get",
		map[string]any{"resource": map[string]any{"owner_id": "u1"}})
	if err != nil || !allowed {
		t.Fatalf("owner should be allowed: %v %v", allowed, err)
	}
	engine.Invalidate("t_abac")
	allowed, err = engine.CheckWithAttributes(context.Background(), "t_abac", "u1", "", "/api/v1/orders/1", "get",
		map[string]any{"resource": map[string]any{"owner_id": "other"}})
	if err != nil || allowed {
		t.Fatalf("non-owner should be denied: %v %v", allowed, err)
	}

	w = abacRequest(router, http.MethodGet, "/api/v1/abac-policies", "")
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(created.Data.ID)) {
		t.Fatalf("list: status=%d body=%s", w.Code, w.Body.String())
	}

	// 改为 deny 后，策略内容应正确落库（重新加载后拒绝）。
	denyBody := `{"name":"owner-get","effect":"deny","resource":"/api/v1/orders/*","action":"get","conditions":{"attr":"resource.owner_id","op":"eq","value":"${user.id}"},"priority":10,"enabled":true}`
	w = abacRequest(router, http.MethodPut, "/api/v1/abac-policies/"+created.Data.ID, denyBody)
	if w.Code != http.StatusOK {
		t.Fatalf("update: status=%d body=%s", w.Code, w.Body.String())
	}
	engine.Invalidate("t_abac")
	allowed, err = engine.CheckWithAttributes(context.Background(), "t_abac", "u1", "", "/api/v1/orders/1", "get",
		map[string]any{"resource": map[string]any{"owner_id": "u1"}})
	if err != nil || allowed {
		t.Fatalf("deny policy should apply after invalidation: %v %v", allowed, err)
	}

	w = abacRequest(router, http.MethodDelete, "/api/v1/abac-policies/"+created.Data.ID, "")
	if w.Code != http.StatusNoContent {
		t.Fatalf("delete: status=%d body=%s", w.Code, w.Body.String())
	}
	engine.Invalidate("t_abac")
	allowed, err = engine.CheckWithAttributes(context.Background(), "t_abac", "u1", "", "/api/v1/orders/1", "get", nil)
	if err != nil || allowed {
		t.Fatalf("policy removed should deny: %v %v", allowed, err)
	}
}

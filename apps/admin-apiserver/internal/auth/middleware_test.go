package auth_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	adminauth "github.com/iam-platform/iam/apps/admin-apiserver/internal/auth"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/admincontract"
	"github.com/iam-platform/iam/packages/go/platform/response"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
)

type fakeAuthorizer struct {
	resp *authpb.AuthorizeResponse
	err  error
	// 记录调用入参：证明 resource/action/token 由 middleware 构造。
	gotReq *authpb.AuthorizeRequest
}

func (f *fakeAuthorizer) Authorize(_ context.Context, in *authpb.AuthorizeRequest, _ ...grpc.CallOption) (*authpb.AuthorizeResponse, error) {
	f.gotReq = in
	return f.resp, f.err
}

func allowedResp(roles ...string) *authpb.AuthorizeResponse {
	return &authpb.AuthorizeResponse{Allowed: true, UserId: "u1", TenantId: "t1", Roles: roles}
}

func newEngine(v *fakeAuthorizer) *gin.Engine {
	gin.SetMode(gin.TestMode)
	e := gin.New()
	e.Use(adminauth.New(v).Handler())
	e.GET("/api/v1/orgs", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"user_id":        c.GetString(adminauth.CtxUserID),
			"tenant_id":      mustTenant(c.Request.Context()),
			"policy_version": c.GetInt64(adminauth.CtxPolicyVersion),
		})
	})
	e.GET("/api/v1/tenants", func(c *gin.Context) { c.Status(http.StatusOK) })
	e.GET("/api/v1/tenants/:id/config", func(c *gin.Context) { c.Status(http.StatusOK) })
	e.GET("/api/v1/tenants/me/config", func(c *gin.Context) { c.Status(http.StatusOK) })
	return e
}

func mustTenant(ctx context.Context) string {
	tid, _ := domain.TenantIDFromContext(ctx)
	return tid
}

func decodeError(t *testing.T, w *httptest.ResponseRecorder) response.ErrorEnvelope {
	t.Helper()
	var env response.ErrorEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode error response: %v, body=%s", err, w.Body.String())
	}
	return env
}

func TestMiddlewareRejectsMissingToken(t *testing.T) {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/orgs", nil)
	newEngine(&fakeAuthorizer{}).ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d", w.Code)
	}
	env := decodeError(t, w)
	if env.Error.Code != response.CodeUnauthorized {
		t.Fatalf("error code = %s", env.Error.Code)
	}
}

func TestMiddlewareInjectsAuthoritativeContext(t *testing.T) {
	v := &fakeAuthorizer{resp: &authpb.AuthorizeResponse{
		Allowed: true, UserId: "u1", TenantId: "t1", Roles: []string{"tenant_admin"}, PolicyVersion: 9,
	}}
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/orgs", nil)
	req.Header.Set("Authorization", "Bearer jwt")
	req.Header.Set("X-Tenant-ID", "spoofed") // 必须被 token 中的 tid 覆盖
	newEngine(v).ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var got struct {
		UserID        string `json:"user_id"`
		TenantID      string `json:"tenant_id"`
		PolicyVersion int64  `json:"policy_version"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.UserID != "u1" || got.TenantID != "t1" || got.PolicyVersion != 9 {
		t.Fatalf("context values = %+v", got)
	}
}

func TestMiddlewarePropagatesErrorCode(t *testing.T) {
	v := &fakeAuthorizer{resp: &authpb.AuthorizeResponse{ErrorCode: "USER_DISABLED"}}
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/orgs", nil)
	req.Header.Set("Authorization", "Bearer jwt")
	newEngine(v).ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d", w.Code)
	}
	env := decodeError(t, w)
	details, _ := env.Error.Details.(map[string]any)
	if details["error_code"] != "USER_DISABLED" {
		t.Fatalf("details = %v", env.Error.Details)
	}
}

func TestB2PlatformEndpointsRequireIndependentAuthority(t *testing.T) {
	v := &fakeAuthorizer{resp: allowedResp("tenant_admin")}
	e := newEngine(v)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants", nil)
	req.Header.Set("Authorization", "Bearer jwt")
	e.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}

	v.resp.Roles = []string{adminauth.RoleSuperAdmin}
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/tenants", nil)
	req.Header.Set("Authorization", "Bearer jwt")
	e.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatal("same-named business role passed platform gate")
	}
	v.resp.PlatformAuthority = true
	v.resp.IdentityTenantId = "platform"
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/tenants", nil)
	req.Header.Set("Authorization", "Bearer jwt")
	e.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
}

func TestTenantScopedConfigRouteNeedsNoPlatformAuthority(t *testing.T) {
	v := &fakeAuthorizer{resp: allowedResp("tenant_admin")}
	e := newEngine(v)

	// 同一 URL 前缀下，平台级路由仍要求独立平台权限。
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/tenants/t1/config", nil)
	req.Header.Set("Authorization", "Bearer jwt")
	e.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("platform config route status = %d", w.Code)
	}

	// 契约声明为 tenant scope 的自助配置路由只走普通 RBAC。
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/v1/tenants/me/config", nil)
	req.Header.Set("Authorization", "Bearer jwt")
	e.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("own config route status = %d, body = %s", w.Code, w.Body.String())
	}
	if v.gotReq.GetResource() != "/api/v1/tenants/me/config" {
		t.Fatalf("authorize resource = %q", v.gotReq.GetResource())
	}
}

func TestMiddlewareHandlesGRPCError(t *testing.T) {
	v := &fakeAuthorizer{err: errors.New("connection refused")}
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/orgs", nil)
	req.Header.Set("Authorization", "Bearer jwt")
	newEngine(v).ServeHTTP(w, req)

	// 传输/上游故障不是凭据失效：必须 503，避免 SDK 触发刷新与重登风暴。
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d", w.Code)
	}
	env := decodeError(t, w)
	details, _ := env.Error.Details.(map[string]any)
	if details["error_code"] != "AUTH_UNAVAILABLE" || env.Error.Code != response.CodeStateUnavailable {
		t.Fatalf("envelope = %+v", env.Error)
	}
}

// TestMiddlewareClassifiesStateAndLifecycleCodes 守护 401/403/503 三态映射：
// 状态不可用可重试，租户生命周期拒绝禁止刷新，凭据失效才触发重登。
func TestMiddlewareClassifiesStateAndLifecycleCodes(t *testing.T) {
	for _, tc := range []struct {
		name       string
		code       string
		wantStatus int
		wantCode   string
	}{
		{"state unavailable", "STATE_UNAVAILABLE", http.StatusServiceUnavailable, response.CodeStateUnavailable},
		{"tenant disabled", "TENANT_DISABLED", http.StatusForbidden, response.CodeForbidden},
		{"tenant deleted", "TENANT_DELETED", http.StatusForbidden, response.CodeForbidden},
		{"tenant not found", "TENANT_NOT_FOUND", http.StatusForbidden, response.CodeForbidden},
		{"token invalid", "TOKEN_INVALID", http.StatusUnauthorized, response.CodeUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := &fakeAuthorizer{resp: &authpb.AuthorizeResponse{ErrorCode: tc.code}}
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/api/v1/orgs", nil)
			req.Header.Set("Authorization", "Bearer jwt")
			newEngine(v).ServeHTTP(w, req)

			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.wantStatus, w.Body.String())
			}
			env := decodeError(t, w)
			if env.Error.Code != tc.wantCode {
				t.Fatalf("error code = %s, want %s", env.Error.Code, tc.wantCode)
			}
			details, _ := env.Error.Details.(map[string]any)
			if details["error_code"] != tc.code {
				t.Fatalf("details = %v", env.Error.Details)
			}
		})
	}
}

// TestMiddlewarePassesTokenAndRouteToAuthorize 证明 middleware 把 token 与 transport
// path 交给 auth-service，并在 attrs 中携带语义权限码；context 下游只读语义坐标。
func TestMiddlewarePassesTokenAndRouteToAuthorize(t *testing.T) {
	v := &fakeAuthorizer{resp: allowedResp("tenant_admin")}
	gin.SetMode(gin.TestMode)
	e := gin.New()
	e.Use(adminauth.New(v).Handler())
	e.GET("/api/v1/orgs", func(c *gin.Context) {
		decision, _ := adminauth.DecisionFromContext(c.Request.Context())
		c.JSON(http.StatusOK, gin.H{
			"token": c.GetString(adminauth.CtxToken), "resource": decision.Resource, "action": decision.Action,
		})
	})

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/orgs", nil)
	req.Header.Set("Authorization", "Bearer signed-jwt")
	e.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var got struct {
		Token    string `json:"token"`
		Resource string `json:"resource"`
		Action   string `json:"action"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Token != "signed-jwt" || got.Resource != "org:read" || got.Action != "read" {
		t.Fatalf("decision = %+v", got)
	}
	// 必须断言真正发给 auth-service 的请求：gin ctx 里的 token 正确不代表
	// Authorize RPC 收到了它（身份由 auth-service 从 RPC token 解析）。
	if v.gotReq == nil || v.gotReq.GetToken() != "signed-jwt" {
		t.Fatalf("Authorize RPC token = %v, want signed-jwt", v.gotReq)
	}
	if v.gotReq.GetResource() != "/api/v1/orgs" || v.gotReq.GetAction() != "get" || v.gotReq.GetOrgId() != "" {
		t.Fatalf("Authorize RPC params = %+v", v.gotReq)
	}
	if v.gotReq.GetAttrs()[admincontract.PermissionResourceAttr] != "org:read" ||
		v.gotReq.GetAttrs()[admincontract.PermissionActionAttr] != "read" {
		t.Fatalf("Authorize RPC attrs = %v", v.gotReq.GetAttrs())
	}
}

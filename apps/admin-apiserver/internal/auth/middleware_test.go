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
	"github.com/iam-platform/iam/packages/go/platform/response"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
)

type fakeValidator struct {
	resp *authpb.ValidateTokenResponse
	err  error
}

func (f *fakeValidator) ValidateToken(context.Context, *authpb.ValidateTokenRequest, ...grpc.CallOption) (*authpb.ValidateTokenResponse, error) {
	return f.resp, f.err
}

func newEngine(v *fakeValidator) *gin.Engine {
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
	newEngine(&fakeValidator{}).ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d", w.Code)
	}
	env := decodeError(t, w)
	if env.Error.Code != response.CodeUnauthorized {
		t.Fatalf("error code = %s", env.Error.Code)
	}
}

func TestMiddlewareInjectsAuthoritativeContext(t *testing.T) {
	v := &fakeValidator{resp: &authpb.ValidateTokenResponse{
		Valid: true, UserId: "u1", TenantId: "t1", Roles: []string{"tenant_admin"}, PolicyVersion: 9,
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
	v := &fakeValidator{resp: &authpb.ValidateTokenResponse{Valid: false, ErrorCode: "USER_DISABLED"}}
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

func TestPlatformEndpointsRequireSuperadmin(t *testing.T) {
	v := &fakeValidator{resp: &authpb.ValidateTokenResponse{
		Valid: true, UserId: "u1", TenantId: "t1", Roles: []string{"tenant_admin"},
	}}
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
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
}

func TestMiddlewareHandlesGRPCError(t *testing.T) {
	v := &fakeValidator{err: errors.New("connection refused")}
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/orgs", nil)
	req.Header.Set("Authorization", "Bearer jwt")
	newEngine(v).ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d", w.Code)
	}
	env := decodeError(t, w)
	details, _ := env.Error.Details.(map[string]any)
	if details["error_code"] != "AUTH_UNAVAILABLE" {
		t.Fatalf("details = %v", env.Error.Details)
	}
}

// TestMiddlewareStoresTokenForAuthorize 证明 middleware 把已验签 token 存入 ctx，
// 供下游 GRPCAuthorizer 调用 auth-service Authorize（身份由 auth-service 从 token 解析）。
func TestMiddlewareStoresTokenForAuthorize(t *testing.T) {
	v := &fakeValidator{resp: &authpb.ValidateTokenResponse{
		Valid: true, UserId: "u1", TenantId: "t1", Roles: []string{"tenant_admin"},
	}}
	gin.SetMode(gin.TestMode)
	e := gin.New()
	e.Use(adminauth.New(v).Handler())
	e.GET("/api/v1/orgs", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"token": c.GetString(adminauth.CtxToken)})
	})

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/orgs", nil)
	req.Header.Set("Authorization", "Bearer signed-jwt")
	e.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var got struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Token != "signed-jwt" {
		t.Fatalf("CtxToken = %q, want signed-jwt (Authorize needs it)", got.Token)
	}
}

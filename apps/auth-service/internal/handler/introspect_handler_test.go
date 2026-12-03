package handler_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/grpcserver"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"github.com/iam-platform/iam/packages/go/rbac"
)

type fakeIntrospector struct {
	resp *authpb.AuthorizeResponse
	req  *authpb.AuthorizeRequest
}

func (f *fakeIntrospector) Authorize(_ context.Context, req *authpb.AuthorizeRequest) (*authpb.AuthorizeResponse, error) {
	f.req = req
	return f.resp, nil
}

func newIntrospectRouter(i handler.Introspector) *handler.OIDCRouter {
	gin.SetMode(gin.TestMode)
	r := handler.NewOIDCRouter(nil, oidc.NewKeyManager("iss", oidc.NewTestGate(nil, nil, nil, "")), nil, nil, "iss",
		tenantadmission.NewStubAdmission(), ratelimit.NewNoop())
	r.SetIntrospector(i)
	return r
}

func introspectReq(r *handler.OIDCRouter, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/introspect", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// TestIntrospectDelegatesToAuthorizer 证明 HTTP 端点把 token/resource/action
// 交给同一决策器；身份只从 token 解析，请求体没有 user_id 字段可伪造。
func TestIntrospectDelegatesToAuthorizer(t *testing.T) {
	fake := &fakeIntrospector{resp: &authpb.AuthorizeResponse{
		Allowed: true, UserId: "u_from_token", TenantId: "t1", Roles: []string{"viewer"},
	}}
	r := newIntrospectRouter(fake)

	w := introspectReq(r, `{"token":"jwt","resource":"/api/v1/orders/:id","action":"GET","org_id":"org1","attrs":{"request.path":"/api/v1/orders/42"}}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if fake.req == nil || fake.req.GetToken() != "jwt" || fake.req.GetResource() != "/api/v1/orders/:id" || fake.req.GetAction() != "get" {
		t.Fatalf("authorize req = %+v", fake.req)
	}
	if fake.req.GetOrgId() != "org1" || fake.req.GetAttrs()["request.path"] != "/api/v1/orders/42" {
		t.Fatalf("org/attrs = %+v", fake.req)
	}
	if !bytes.Contains(w.Body.Bytes(), []byte(`"allowed":true`)) || !bytes.Contains(w.Body.Bytes(), []byte(`"u_from_token"`)) {
		t.Fatalf("body = %s", w.Body.String())
	}
}

// TestIntrospectValidation 缺参数返回 400，不调决策器。
func TestIntrospectValidation(t *testing.T) {
	fake := &fakeIntrospector{}
	r := newIntrospectRouter(fake)
	w := introspectReq(r, `{"token":"jwt"}`)
	if w.Code != http.StatusBadRequest || fake.req != nil {
		t.Fatalf("status = %d, called = %v", w.Code, fake.req != nil)
	}
}

// TestIntrospectAuthFailureIs401 token 认证失败 → 401，与策略拒绝（200 allowed=false）区分。
func TestIntrospectAuthFailureIs401(t *testing.T) {
	fake := &fakeIntrospector{resp: &authpb.AuthorizeResponse{ErrorCode: "TOKEN_EXPIRED"}}
	r := newIntrospectRouter(fake)
	w := introspectReq(r, `{"token":"expired","resource":"/r","action":"get"}`)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
}

// TestIntrospectPolicyDenyIs200 策略拒绝是正常结果（200 allowed=false），不是错误。
func TestIntrospectPolicyDenyIs200(t *testing.T) {
	fake := &fakeIntrospector{resp: &authpb.AuthorizeResponse{Allowed: false}}
	r := newIntrospectRouter(fake)
	w := introspectReq(r, `{"token":"jwt","resource":"/r","action":"get"}`)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"allowed":false`)) {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
}

// TestIntrospectFailsClosedWithoutDecider 未注入决策器时 503，不降级放行。
func TestIntrospectFailsClosedWithoutDecider(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := handler.NewOIDCRouter(nil, oidc.NewKeyManager("iss", oidc.NewTestGate(nil, nil, nil, "")), nil, nil, "iss",
		tenantadmission.NewStubAdmission(), ratelimit.NewNoop())
	w := introspectReq(r, `{"token":"jwt","resource":"/r","action":"get"}`)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
}

// TestIntrospectWithRealDecider 端到端验证 HTTP introspect 走真实
// grpcserver.Server.Authorize：身份从 token 解析、策略判定、角色回传。
func TestIntrospectWithRealDecider(t *testing.T) {
	// grpcserver.Server 可用 handler 包直接构造（无循环依赖）。
	verifier := &introspectVerifier{subject: "u_real", tenant: "t1"}
	server := grpcserver.NewServer(verifier, nil, &introspectStates{}, tenantadmission.NewStubAdmission(), nil)
	server.SetPolicyChecker(&introspectPolicy{allow: true, roles: []string{"viewer"}})

	gin.SetMode(gin.TestMode)
	r := handler.NewOIDCRouter(nil, oidc.NewKeyManager("iss", oidc.NewTestGate(nil, nil, nil, "")), nil, nil, "iss",
		tenantadmission.NewStubAdmission(), ratelimit.NewNoop())
	r.SetIntrospector(server)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/introspect",
		bytes.NewBufferString(`{"token":"jwt","resource":"/api/v1/orders/:id","action":"get"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if !bytes.Contains(w.Body.Bytes(), []byte(`"allowed":true`)) || !bytes.Contains(w.Body.Bytes(), []byte(`"u_real"`)) {
		t.Fatalf("body = %s", w.Body.String())
	}
}

type introspectVerifier struct{ subject, tenant string }

func (v *introspectVerifier) VerifyToken(context.Context, string) (oidc.TokenClaims, error) {
	return oidc.TokenClaims{Subject: v.subject, TenantID: v.tenant}, nil
}

type introspectStates struct{}

func (s *introspectStates) UserActive(context.Context, string, string) (bool, error) {
	return true, nil
}
func (s *introspectStates) UsersActive(_ context.Context, _ string, ids []string) (map[string]bool, error) {
	out := map[string]bool{}
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}
func (s *introspectStates) RolesForUser(context.Context, string, string) ([]string, error) {
	return nil, nil
}

type introspectPolicy struct {
	allow bool
	roles []string
}

func (p *introspectPolicy) Evaluate(context.Context, string, string, string, string, string, map[string]any) (rbac.Decision, error) {
	return rbac.Decision{Allowed: p.allow, Roles: p.roles}, nil
}
func (p *introspectPolicy) Check(context.Context, string, string, string, string, string, map[string]any) (bool, error) {
	return p.allow, nil
}
func (p *introspectPolicy) RolesFor(context.Context, string, string) ([]string, error) {
	return p.roles, nil
}
func (p *introspectPolicy) Invalidate(string) {}

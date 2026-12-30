package handler_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/grpcserver"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/platformauth"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"github.com/iam-platform/iam/packages/go/rbac"
)

type fakeIntrospector struct {
	resp            *authpb.AuthorizeResponse
	req             *authpb.AuthorizeRequest
	claimsCalls     int
	authorizeCalls  int
	lastTokenClaims oidc.TokenClaims
}

func (f *fakeIntrospector) Authorize(_ context.Context, req *authpb.AuthorizeRequest) (*authpb.AuthorizeResponse, error) {
	f.authorizeCalls++
	f.req = req
	return f.resp, nil
}

func (f *fakeIntrospector) AuthorizeClaims(_ context.Context, req *authpb.AuthorizeRequest, claims oidc.TokenClaims) (*authpb.AuthorizeResponse, error) {
	f.claimsCalls++
	f.req = req
	f.lastTokenClaims = claims
	return f.resp, nil
}

// testCallerAudiences 是测试调用方登记的判定范围，覆盖本文件用到的 resource。
// 调用方没有登记范围时端点失败关闭（见 introspect_tenant_scope_test.go）。
var testCallerAudiences = []string{"/api/v1/orders/:id", "/r", oidc.UserinfoAudience}

func newIntrospectRouter(i handler.Introspector) *handler.OIDCRouter {
	gin.SetMode(gin.TestMode)
	return testsupport.OIDCRouter(testsupport.OIDCRouterOptions{
		Keys:   oidc.NewKeyManager("iss", oidc.NewTestGate(nil, nil, nil, "")),
		Issuer: "iss", Introspector: i,
		IntrospectAuth: handler.StaticIntrospectAuthenticator{ResourceAudiences: testCallerAudiences},
	})
}

func introspectReq(r *handler.OIDCRouter, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/oauth2/authorize-check", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	// 测试路由显式注入 StaticIntrospectAuthenticator；仍需携带 Basic 头走认证入口。
	req.SetBasicAuth("resource-server", "test-secret")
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

	w := introspectReq(r, `{"tenant_id":"t1","token":"jwt","resource":"/api/v1/orders/:id","action":"GET","org_id":"org1","attrs":{"request.path":"/api/v1/orders/42"}}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if fake.req == nil || fake.req.GetToken() != "jwt" || fake.req.GetResource() != "/api/v1/orders/:id" || fake.req.GetAction() != "get" {
		t.Fatalf("authorize req = %+v", fake.req)
	}
	// 调用方租户必须钉进决策请求：判定作用域不能由 token 或请求体自行决定。
	if fake.req.GetTenantId() != "t1" {
		t.Fatalf("authorize tenant = %q, want t1", fake.req.GetTenantId())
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
	w := introspectReq(r, `{"tenant_id":"t1","token":"expired","resource":"/r","action":"get"}`)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
}

// TestIntrospectPolicyDenyIs200 策略拒绝是正常结果（200 allowed=false），不是错误。
func TestIntrospectPolicyDenyIs200(t *testing.T) {
	fake := &fakeIntrospector{resp: &authpb.AuthorizeResponse{Allowed: false}}
	r := newIntrospectRouter(fake)
	w := introspectReq(r, `{"tenant_id":"t1","token":"jwt","resource":"/r","action":"get"}`)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"allowed":false`)) {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
}

// TestIntrospectFailsClosedWithoutDecider 决策器是构造必需依赖：缺它时构造失败，
// 不存在「未配置但请求仍给出决策」的降级路径。
func TestIntrospectFailsClosedWithoutDecider(t *testing.T) {
	gin.SetMode(gin.TestMode)
	defer func() {
		if recover() == nil {
			t.Fatal("OIDC module accepted a missing introspector")
		}
	}()
	_ = handler.NewOIDCRouter(handler.OIDCRouterDeps{})
}

// TestIntrospectWithRealDecider 端到端验证 HTTP introspect 走真实
// grpcserver.Server.Authorize：身份从 token 解析、策略判定、角色回传。
func TestIntrospectWithRealDecider(t *testing.T) {
	// 与生产跨同一个 ServerDeps seam；未聚焦的 seam 由显式空适配器占用。
	verifier := &introspectVerifier{subject: "u_real", tenant: "t1"}
	server := grpcserver.NewServer(grpcserver.ServerDeps{
		Verifier: verifier, States: &introspectStates{}, Sessions: sso.NewMemoryStore(),
		Admission:  tenantadmission.NewStubAdmission(),
		Revocation: platformcred.New(platformcred.NewMemorySink(), nil, 0), Policies: &introspectPolicy{allow: true, roles: []string{"viewer"}},
		Platform: introspectPlatform{}, Lockouts: introspectLockouts{},
		LockoutUsers: newMemStore(), Recovery: introspectSender{},
	})

	gin.SetMode(gin.TestMode)
	r := testsupport.OIDCRouter(testsupport.OIDCRouterOptions{
		Keys:   oidc.NewKeyManager("iss", oidc.NewTestGate(nil, nil, nil, "")),
		Issuer: "iss", Introspector: server,
		IntrospectAuth: handler.StaticIntrospectAuthenticator{ResourceAudiences: testCallerAudiences},
	})

	req := httptest.NewRequest(http.MethodPost, "/oauth2/authorize-check",
		bytes.NewBufferString(`{"tenant_id":"t1","token":"jwt","resource":"/api/v1/orders/:id","action":"get"}`))
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth("resource-server", "test-secret")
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
	// 夹具代表管理面 token（iam-admin 受众 + 内建 scope）：这些用例验证决策器
	// 接线与策略结果；业务资源的 scope 覆盖门禁由自定义受众用例覆盖。
	return oidc.TokenClaims{Subject: v.subject, TenantID: v.tenant, Audience: oidc.AdminAudience, Scope: "openid"}, nil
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

type introspectBumper struct{}

func (introspectBumper) Bump(context.Context, string, string) error { return nil }

type introspectPlatform struct{}

func (introspectPlatform) Authorize(context.Context, string, string, string, string) (platformauth.Authority, error) {
	return platformauth.Authority{}, nil
}

type introspectLockouts struct{}

func (introspectLockouts) CheckMany(context.Context, []string) (map[string]lockout.Status, error) {
	return map[string]lockout.Status{}, nil
}
func (introspectLockouts) Clear(context.Context, string) error { return nil }

type introspectSender struct{}

func (introspectSender) SendVerification(context.Context, string, string) error { return nil }

// TestIntrospectRejectsDPoPBoundTokenWithoutProof 证明 DPoP-bound token 不能被
// 降级成 bearer：缺持有证明时必须 401，且不得调用策略决策器。
func TestIntrospectRejectsDPoPBoundTokenWithoutProof(t *testing.T) {
	keys := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	keys.GenerateKey("t1")
	token, err := keys.SignWithContext(context.Background(), oidc.TokenClaims{
		Subject: "u1", TenantID: "t1", Audience: oidc.UserinfoAudience,
		Audiences: []string{oidc.UserinfoAudience}, Purpose: "access", CNFJKT: "jkt-bound",
	}, time.Hour)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	fake := &fakeIntrospector{resp: &authpb.AuthorizeResponse{Allowed: true}}
	gin.SetMode(gin.TestMode)
	r := testsupport.OIDCRouter(testsupport.OIDCRouterOptions{
		Keys: keys, Issuer: "https://auth.example.com", Introspector: fake,
		IntrospectAuth: handler.StaticIntrospectAuthenticator{ResourceAudiences: []string{oidc.UserinfoAudience}},
	})
	body := `{"tenant_id":"t1","token":"` + token + `","resource":"iam-userinfo","action":"GET"}`
	w := introspectReq(r, body)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 (no DPoP proof): %s", w.Code, w.Body.String())
	}
	if fake.req != nil {
		t.Fatal("policy decision must not run for an unproven DPoP token")
	}
}

// 回归：自定义已验证受众（如 https://orders.example.com）配合路由模板与语义权限码，
// 经真实 KeyManager（ResourceAudience="iam-admin"）+ 真实 grpcserver.Server.AuthorizeForAudience 必须正常通过，
// 且拒绝受众不匹配的 token 与越界 audience。
func TestAuthorizeCheckWithRealKeyManagerAndCustomAudience(t *testing.T) {
	const customAud = "https://orders.example.com"
	keys := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""), oidc.AdminAudience)
	if _, err := keys.GenerateKey("t1"); err != nil {
		t.Fatalf("generate key: %v", err)
	}
	orderToken, err := keys.SignWithContext(context.Background(), oidc.TokenClaims{
		Subject: "u_orders", TenantID: "t1", Audience: customAud,
		Audiences: []string{customAud, oidc.UserinfoAudience}, Scope: "openid orders:read", Purpose: "access",
	}, time.Hour)
	if err != nil {
		t.Fatalf("sign order token: %v", err)
	}
	otherToken, err := keys.SignWithContext(context.Background(), oidc.TokenClaims{
		Subject: "u_other", TenantID: "t1", Audience: "https://billing.example.com",
		Audiences: []string{"https://billing.example.com"}, Scope: "openid", Purpose: "access",
	}, time.Hour)
	if err != nil {
		t.Fatalf("sign other token: %v", err)
	}
	builtinOnlyToken, err := keys.SignWithContext(context.Background(), oidc.TokenClaims{
		Subject: "u_orders", TenantID: "t1", Audience: customAud,
		Audiences: []string{customAud}, Scope: "openid profile", Purpose: "access",
	}, time.Hour)
	if err != nil {
		t.Fatalf("sign builtin-only token: %v", err)
	}

	server := grpcserver.NewServer(grpcserver.ServerDeps{
		Verifier: keys, States: &introspectStates{}, Sessions: sso.NewMemoryStore(),
		Admission:  tenantadmission.NewStubAdmission(),
		Revocation: platformcred.New(platformcred.NewMemorySink(), nil, 0),
		Policies:   &introspectPolicy{allow: true, roles: []string{"orders-viewer"}},
		Platform:   introspectPlatform{}, Lockouts: introspectLockouts{},
		LockoutUsers: newMemStore(), Recovery: introspectSender{},
	})
	gin.SetMode(gin.TestMode)
	r := testsupport.OIDCRouter(testsupport.OIDCRouterOptions{
		Keys: keys, Issuer: "https://auth.example.com", Introspector: server,
		IntrospectAuth: handler.StaticIntrospectAuthenticator{ResourceAudiences: []string{customAud}},
	})

	// 1) 正向：audience 为已登记自定义受众，resource 为业务路由模板，permission_resource 命中 token scope。
	w := introspectReq(r, `{"tenant_id":"t1","token":"`+orderToken+`","audience":"`+customAud+`","resource":"/api/v1/orders/:id","action":"GET","permission_resource":"orders:read","permission_action":"read"}`)
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"allowed":true`)) || !bytes.Contains(w.Body.Bytes(), []byte(`"u_orders"`)) {
		t.Fatalf("custom audience authorize-check failed: %d %s", w.Code, w.Body.String())
	}

	// 2) token 受众不匹配调用方 audience → 401。
	wWrongAud := introspectReq(r, `{"tenant_id":"t1","token":"`+otherToken+`","audience":"`+customAud+`","resource":"/api/v1/orders/:id","action":"GET"}`)
	if wWrongAud.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token audience status = %d, want 401: %s", wWrongAud.Code, wWrongAud.Body.String())
	}

	// 3) 请求声明未登记的 audience → 403。
	wOutside := introspectReq(r, `{"tenant_id":"t1","token":"`+orderToken+`","audience":"https://billing.example.com","resource":"/api/v1/orders/:id","action":"GET"}`)
	if wOutside.Code != http.StatusForbidden {
		t.Fatalf("unregistered audience status = %d, want 403: %s", wOutside.Code, wOutside.Body.String())
	}

	// 4) 业务资源受众 token 只带内建 scope：即使 RBAC 放行也必须被 scope 覆盖拒绝。
	wBuiltin := introspectReq(r, `{"tenant_id":"t1","token":"`+builtinOnlyToken+`","audience":"`+customAud+`","resource":"/api/v1/orders/:id","action":"GET","permission_resource":"orders:read","permission_action":"read"}`)
	if wBuiltin.Code != http.StatusUnauthorized || !bytes.Contains(wBuiltin.Body.Bytes(), []byte(`"SCOPE_INSUFFICIENT"`)) {
		t.Fatalf("builtin-only business token = %d %s, want 401 SCOPE_INSUFFICIENT", wBuiltin.Code, wBuiltin.Body.String())
	}
}

// TestAuthorizeCheckUsesSinglePassAuthorizeClaims 证明合法 token 只验签一次：
// handler 完成受控 audience 验签后直接把已验签 claims 交给 AuthorizeClaims，不再走 Authorize 二次验签。
func TestAuthorizeCheckUsesSinglePassAuthorizeClaims(t *testing.T) {
	keys := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	aud := "https://orders.example.com"
	tok, err := keys.SignWithContext(context.Background(), oidc.TokenClaims{
		Subject: "u_single", TenantID: "t1", Audience: aud,
		Audiences: []string{aud}, Scope: "openid orders:read", Purpose: "access",
	}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeIntrospector{resp: &authpb.AuthorizeResponse{Allowed: true, UserId: "u_single", TenantId: "t1"}}
	r := testsupport.OIDCRouter(testsupport.OIDCRouterOptions{
		Keys: keys, Issuer: "https://auth.example.com", Introspector: fake,
		IntrospectAuth: handler.StaticIntrospectAuthenticator{ResourceAudiences: []string{aud}},
	})
	w := introspectReq(r, `{"tenant_id":"t1","token":"`+tok+`","audience":"`+aud+`","resource":"/orders","action":"get"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", w.Code, w.Body.String())
	}
	if fake.claimsCalls != 1 || fake.authorizeCalls != 0 {
		t.Fatalf("claimsCalls=%d authorizeCalls=%d, want 1/0 (single-pass verify)", fake.claimsCalls, fake.authorizeCalls)
	}
	if fake.lastTokenClaims.Subject != "u_single" || fake.lastTokenClaims.TenantID != "t1" {
		t.Fatalf("passed claims = %+v", fake.lastTokenClaims)
	}
}

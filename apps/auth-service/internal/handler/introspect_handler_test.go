package handler_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authz"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/platform/platformauth"
	"github.com/iam-platform/iam/packages/go/rbac"
)

func newDecision(keys *oidc.KeyManager, allow bool) *authz.Module {
	return authz.New(authz.Deps{Verifier: keys, States: &introspectStates{},
		Admission: tenantadmission.NewStubAdmission(),
		Policies:  &introspectPolicy{allow: allow, roles: []string{"orders-viewer"}}, Platform: introspectPlatform{}})
}

func newResourceRouter(keys *oidc.KeyManager, audiences []string, decision *authz.Module) *handler.OIDCRouter {
	return testsupport.OIDCRouter(testsupport.OIDCRouterOptions{Keys: keys, Issuer: "https://auth.example.com",
		Clients: testsupport.ResourceClients("t1", "resource-server", "test-secret", audiences), Authorization: decision})
}

func introspectReq(r *handler.OIDCRouter, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/oauth2/authorize-check", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.SetBasicAuth("resource-server", "test-secret")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestAuthorizeCheckValidationAndInvalidToken(t *testing.T) {
	keys := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	r := newResourceRouter(keys, []string{"/r"}, newDecision(keys, true))
	for _, tc := range []struct {
		body   string
		status int
	}{
		{`{"token":"jwt"}`, http.StatusBadRequest},
		{`{"tenant_id":"t1","token":"jwt","resource":"/r","action":"get"}`, http.StatusUnauthorized},
	} {
		w := introspectReq(r, tc.body)
		if w.Code != tc.status {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
	}
}

func TestIntrospectFailsClosedWithoutDecider(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("OIDC module accepted missing dependencies")
		}
	}()
	_ = handler.NewOIDCRouter(handler.OIDCRouterDeps{})
}

type introspectStates struct{}

func (s *introspectStates) UserActive(context.Context, string, string) (bool, error) {
	return true, nil
}

type introspectPolicy struct {
	allow bool
	roles []string
}

func (p *introspectPolicy) Evaluate(context.Context, string, string, string, string, string, map[string]any) (rbac.Decision, error) {
	return rbac.Decision{Allowed: p.allow, Roles: p.roles}, nil
}

type introspectPlatform struct{}

func (introspectPlatform) Authorize(context.Context, string, string, string, string) (platformauth.Authority, error) {
	return platformauth.Authority{}, nil
}

// 回归：自定义已验证受众（如 https://orders.example.com）配合路由模板与语义权限码，
// 经真实 KeyManager（ResourceAudience="iam-admin"）+ 真实 authz.Module.Authorize 必须正常通过，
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

	decision := newDecision(keys, true)
	r := newResourceRouter(keys, []string{customAud}, decision)

	// 管理令牌不得回退到 iam-admin 判定并跨过资源 audience。
	managementToken, err := keys.SignWithContext(context.Background(), oidc.TokenClaims{
		Subject: "u_admin", TenantID: "t1", Audience: oidc.AdminAudience,
		Audiences: []string{oidc.AdminAudience}, Scope: "openid", Purpose: "access",
	}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	wManagement := introspectReq(r, `{"tenant_id":"t1","token":"`+managementToken+`","audience":"`+customAud+`","resource":"/api/v1/orders/:id","action":"GET","permission_resource":"orders:read","permission_action":"read"}`)
	if wManagement.Code != http.StatusUnauthorized || bytes.Contains(wManagement.Body.Bytes(), []byte("u_admin")) {
		t.Fatalf("management token crossed resource audience: %d %s", wManagement.Code, wManagement.Body.String())
	}

	boundToken, err := keys.SignWithContext(context.Background(), oidc.TokenClaims{
		Subject: "u_bound", TenantID: "t1", Audience: customAud,
		Scope: "orders:read", Purpose: "access", CNFJKT: "bound-key",
	}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	wBound := introspectReq(r, `{"tenant_id":"t1","token":"`+boundToken+`","audience":"`+customAud+`","resource":"/orders","action":"GET","permission_resource":"orders:read","permission_action":"read"}`)
	if wBound.Code != http.StatusUnauthorized || !bytes.Contains(wBound.Body.Bytes(), []byte(`"invalid_dpop_proof"`)) || bytes.Contains(wBound.Body.Bytes(), []byte("u_bound")) {
		t.Fatalf("unproven DPoP token = %d %s", wBound.Code, wBound.Body.String())
	}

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

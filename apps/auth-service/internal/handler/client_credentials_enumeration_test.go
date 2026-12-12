package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
)

const (
	ccTenantID      = "t_cc"
	ccServiceClient = "svc"
	ccPublicClient  = "pub"
	ccNoSAClient    = "no-sa"
	ccClientSecret  = "svc-secret"
	ccGrantedScope  = "billing.read"
	ccMissingClient = "does-not-exist"
)

// countingPermissions 记录 RBAC 查询次数：认证失败时一次都不应该发生。
type countingPermissions struct {
	codes []string
	calls atomic.Int32
}

func (p *countingPermissions) PermissionsFor(context.Context, string, string) ([]string, error) {
	p.calls.Add(1)
	return append([]string(nil), p.codes...), nil
}

type clientCredentialsHarness struct {
	router      *handler.OIDCRouter
	permissions *countingPermissions
}

// newClientCredentialsHarness 用与生产相同的装配方式构造 /oauth2/token：
// 一个可用的 service account、一个 public client、一个没有 service account 的
// confidential client，全部登记在同一个租户下。
func newClientCredentialsHarness(t *testing.T) *clientCredentialsHarness {
	t.Helper()
	hash, err := passwordhash.Default().Hash(ccClientSecret)
	if err != nil {
		t.Fatal(err)
	}
	clients := &memClients{clients: map[string]*handler.Client{
		ccTenantID + ":" + ccServiceClient: {
			TenantID: ccTenantID, ClientID: ccServiceClient, Name: "service account",
			ClientType: "confidential", TokenEndpointAuthMethod: "client_secret_basic",
			SecretHash: hash, Status: "active", ServiceAccountID: "sa-1",
			GrantTypes: []string{"client_credentials"}, Scopes: []string{ccGrantedScope},
			PermissionPoints:  []string{ccGrantedScope},
			ResourceAudiences: []string{oidc.UserinfoAudience},
		},
		ccTenantID + ":" + ccPublicClient: {
			TenantID: ccTenantID, ClientID: ccPublicClient, Name: "public app",
			ClientType: "public", TokenEndpointAuthMethod: "none", Status: "active",
			// 故意登记 ServiceAccountID：认证必须先按 client 类型拒绝，
			// 而不是靠后面的「非服务账户」分支泄露 client 类型。
			ServiceAccountID: "sa-pub",
			GrantTypes:       []string{"client_credentials"}, Scopes: []string{ccGrantedScope},
			PermissionPoints:  []string{ccGrantedScope},
			ResourceAudiences: []string{oidc.UserinfoAudience},
		},
		ccTenantID + ":" + ccNoSAClient: {
			TenantID: ccTenantID, ClientID: ccNoSAClient, Name: "confidential without service account",
			ClientType: "confidential", TokenEndpointAuthMethod: "client_secret_basic",
			SecretHash: hash, Status: "active",
			GrantTypes: []string{"client_credentials"}, Scopes: []string{ccGrantedScope},
			PermissionPoints:  []string{ccGrantedScope},
			ResourceAudiences: []string{oidc.UserinfoAudience},
		},
	}}
	keys := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	if _, err := keys.GenerateKey(ccTenantID); err != nil {
		t.Fatal(err)
	}
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(), keys,
		tenantadmission.NewStubAdmission(), clients)
	permissions := &countingPermissions{codes: []string{ccGrantedScope}}
	router := testsupport.OIDCRouter(testsupport.OIDCRouterOptions{
		Flow: flow, Keys: keys, Clients: clients, Issuer: "https://auth.example.com",
		Permissions: permissions,
	})
	return &clientCredentialsHarness{router: router, permissions: permissions}
}

// post 发送一次 client_credentials 请求，始终使用 HTTP Basic。
func (h *clientCredentialsHarness) post(t *testing.T, clientID, secret, scope string) (int, string) {
	t.Helper()
	form := url.Values{"grant_type": {"client_credentials"}}
	if scope != "" {
		form.Set("scope", scope)
	}
	req := httptest.NewRequest(http.MethodPost,
		"/t/"+ccTenantID+"/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(clientID, secret)
	w := httptest.NewRecorder()
	h.router.ServeHTTP(w, req)
	return w.Code, w.Body.String()
}

func decodeOAuthError(t *testing.T, body string) map[string]string {
	t.Helper()
	var got map[string]string
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("decode oauth error %q: %v", body, err)
	}
	return got
}

// TestClientCredentialsAuthFailuresAreIndistinguishable 是 AUTH-13 的核心回归：
// 未知 client、public client、secret 错误必须返回完全相同的 401，且认证前
// 不能查询 RBAC，否则攻击者可以靠响应差异枚举 client 与权限集。
func TestClientCredentialsAuthFailuresAreIndistinguishable(t *testing.T) {
	h := newClientCredentialsHarness(t)
	cases := []struct {
		name   string
		client string
		secret string
	}{
		{name: "unknown client", client: ccMissingClient, secret: "whatever"},
		{name: "wrong secret", client: ccServiceClient, secret: "wrong-secret"},
		{name: "public client presenting basic auth", client: ccPublicClient, secret: "whatever"},
	}
	bodies := make(map[string]string, len(cases))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// 请求一个主体并不拥有的业务 scope：若认证顺序错误，响应会变成
			// 400 invalid_scope，从而暴露该 client 的存在及其权限集合。
			status, body := h.post(t, tc.client, tc.secret, "billing.write")
			if status != http.StatusUnauthorized {
				t.Fatalf("status = %d body = %s, want 401", status, body)
			}
			errBody := decodeOAuthError(t, body)
			if errBody["error"] != "invalid_client" ||
				errBody["error_description"] != "client authentication failed" {
				t.Fatalf("body = %s, want indistinguishable invalid_client", body)
			}
			bodies[tc.name] = body
		})
	}
	if h.permissions.calls.Load() != 0 {
		t.Fatalf("RBAC queried %d times before authentication, want 0", h.permissions.calls.Load())
	}
	baseline := bodies[cases[0].name]
	for _, tc := range cases[1:] {
		if bodies[tc.name] != baseline {
			t.Fatalf("%s body = %q differs from %q", tc.name, bodies[tc.name], baseline)
		}
	}
}

// 认证通过但 client 不是服务账户：这里已经可以区分，因为调用方证明了自己的身份。
func TestClientCredentialsAuthenticatedNonServiceAccount(t *testing.T) {
	h := newClientCredentialsHarness(t)
	status, body := h.post(t, ccNoSAClient, ccClientSecret, ccGrantedScope)
	if status != http.StatusBadRequest {
		t.Fatalf("status = %d body = %s, want 400", status, body)
	}
	if code := decodeOAuthError(t, body)["error"]; code != "unauthorized_client" {
		t.Fatalf("error = %q, want unauthorized_client", code)
	}
	if h.permissions.calls.Load() != 0 {
		t.Fatalf("RBAC queried for non-service-account client, want 0")
	}
}

// 只有认证成功的调用方才能探测 scope 交集：它得到 invalid_scope 是契约允许的。
func TestClientCredentialsScopeProbeRequiresAuthentication(t *testing.T) {
	h := newClientCredentialsHarness(t)
	status, body := h.post(t, ccServiceClient, ccClientSecret, "billing.write")
	if status != http.StatusBadRequest {
		t.Fatalf("status = %d body = %s, want 400", status, body)
	}
	if code := decodeOAuthError(t, body)["error"]; code != "invalid_scope" {
		t.Fatalf("error = %q, want invalid_scope", code)
	}
	if h.permissions.calls.Load() != 1 {
		t.Fatalf("RBAC queried %d times for authenticated client, want 1", h.permissions.calls.Load())
	}
}

// 正确凭证加已授权 scope 仍然必须正常签发机器 token。
func TestClientCredentialsIssuesTokenAfterAuthentication(t *testing.T) {
	h := newClientCredentialsHarness(t)
	status, body := h.post(t, ccServiceClient, ccClientSecret, ccGrantedScope)
	if status != http.StatusOK {
		t.Fatalf("status = %d body = %s, want 200", status, body)
	}
	var tokens map[string]any
	if err := json.Unmarshal([]byte(body), &tokens); err != nil {
		t.Fatal(err)
	}
	if tokens["access_token"] == "" || tokens["access_token"] == nil {
		t.Fatalf("missing access_token: %s", body)
	}
	if tokens["scope"] != ccGrantedScope {
		t.Fatalf("scope = %v, want %s", tokens["scope"], ccGrantedScope)
	}
	if h.permissions.calls.Load() != 1 {
		t.Fatalf("RBAC queried %d times, want 1", h.permissions.calls.Load())
	}
}

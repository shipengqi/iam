package handler_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	authcred "github.com/iam-platform/iam/apps/auth-service/internal/credentialrevocation"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

const (
	revokeTenantID      = "t_1"
	revokePublicClient  = "app1"
	revokeOtherClient   = "app2"
	revokeConfidential  = "svc1"
	revokeClientSecret  = "svc-secret"
	revokeCustomRes     = "https://billing.example.com/api"
	revokeOtherTenantID = "t_2"
)

// revokeHarness 用与生产相同的装配方式构造撤销端点：三个 client（public、
// confidential、另一个 public），一个共享的撤销 sink 与 refresh store。
type revokeHarness struct {
	router  *handler.OIDCRouter
	keys    *oidc.KeyManager
	refresh *oidc.MemoryRefreshStore
}

func newRevokeHarness(t *testing.T) *revokeHarness {
	t.Helper()
	hash, err := passwordhash.Default().Hash(revokeClientSecret)
	if err != nil {
		t.Fatal(err)
	}
	clients := &memClients{clients: map[string]*handler.Client{
		revokeTenantID + ":" + revokePublicClient: {
			TenantID: revokeTenantID, ClientID: revokePublicClient, Name: "public app",
			ClientType: "public", TokenEndpointAuthMethod: "none", Status: "active",
			GrantTypes: []string{"authorization_code", "refresh_token"},
			Scopes:     []string{"openid", "profile"}, ResourceAudiences: []string{oidc.UserinfoAudience},
			RedirectURIs: []string{"https://app1.example.com/cb"}, RedirectURI: "https://app1.example.com/cb",
		},
		revokeTenantID + ":" + revokeConfidential: {
			TenantID: revokeTenantID, ClientID: revokeConfidential, Name: "confidential app",
			ClientType: "confidential", TokenEndpointAuthMethod: "client_secret_basic", Status: "active",
			SecretHash: hash, GrantTypes: []string{"client_credentials", "authorization_code"},
			Scopes: []string{"billing.read"}, ResourceAudiences: []string{revokeCustomRes},
			RedirectURIs: []string{"https://svc1.example.com/cb"}, RedirectURI: "https://svc1.example.com/cb",
		},
		revokeTenantID + ":" + revokeOtherClient: {
			TenantID: revokeTenantID, ClientID: revokeOtherClient, Name: "other public app",
			ClientType: "public", TokenEndpointAuthMethod: "none", Status: "active",
			GrantTypes: []string{"authorization_code"},
			Scopes:     []string{"openid"}, ResourceAudiences: []string{oidc.UserinfoAudience},
			RedirectURIs: []string{"https://app2.example.com/cb"}, RedirectURI: "https://app2.example.com/cb",
		},
	}}
	revocations := oidc.NewMemoryRevocationStore()
	sessions := sso.NewMemoryStore()
	// 与生产一致：进程级资源受众是 iam-admin，而普通 RP 的 token 受众是
	// iam-userinfo。撤销端点必须按调用方登记的 audience 验签，不能只看进程默认值。
	keys := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, revocations, ""), oidc.AdminAudience)
	keys.GenerateKey("")
	refresh := oidc.NewMemoryRefreshStore()
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), refresh, keys, tenantadmission.NewStubAdmission(), clients)
	router := testsupport.OIDCRouter(testsupport.OIDCRouterOptions{
		Flow: flow, Keys: keys, Clients: clients, Issuer: "https://auth.example.com",
		Sessions: sessions, Revocation: platformcred.New(authcred.NewRedisSink(revocations, sessions), nil, oidc.DefaultRevocationTTL),
	})
	return &revokeHarness{router: router, keys: keys, refresh: refresh}
}

// signAccess 签发一枚与真实签发链路同形状的 access token。
func (h *revokeHarness) signAccess(t *testing.T, claims oidc.TokenClaims) string {
	t.Helper()
	if claims.IssuedAt == 0 {
		claims.IssuedAt = time.Now().Unix()
	}
	token, err := h.keys.Sign(claims, 15*time.Minute)
	if err != nil {
		t.Fatalf("sign access token: %v", err)
	}
	return token
}

type revokeResult struct {
	status  int
	body    string
	revoked bool
	errCode string
}

// post 发送一次撤销请求。basicUser 非空时使用 client_secret_basic。
func (h *revokeHarness) post(t *testing.T, path string, form url.Values, basicUser, basicSecret string) revokeResult {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basicUser != "" {
		req.SetBasicAuth(basicUser, basicSecret)
	}
	w := httptest.NewRecorder()
	h.router.ServeHTTP(w, req)
	result := revokeResult{status: w.Code, body: w.Body.String()}
	var env response.Envelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err == nil {
		if data, ok := env.Data.(map[string]any); ok {
			result.revoked, _ = data["revoked"].(bool)
		}
	}
	var oauthErr map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &oauthErr); err == nil {
		result.errCode = oauthErr["error"]
	}
	return result
}

func TestRevokeAccessTokenWithDefaultAudience(t *testing.T) {
	h := newRevokeHarness(t)
	token := h.signAccess(t, oidc.TokenClaims{
		Subject: "u1", TenantID: revokeTenantID, SessionID: "s1",
		ClientID: revokePublicClient, Audience: oidc.UserinfoAudience,
	})

	got := h.post(t, "/oauth2/revoke", url.Values{
		"token": {token}, "client_id": {revokePublicClient},
	}, "", "")
	if got.status != http.StatusOK || !got.revoked {
		t.Fatalf("revoke = %+v, want 200 revoked:true", got)
	}
	if _, err := h.keys.VerifyAccessToken(context.Background(), token, oidc.UserinfoAudience); !errors.Is(err, oidc.ErrTokenRevoked) {
		t.Fatalf("token after revoke err = %v, want ErrTokenRevoked", err)
	}
}

func TestRevokeAccessTokenWithCustomAudienceUsesClientSecretBasic(t *testing.T) {
	h := newRevokeHarness(t)
	token := h.signAccess(t, oidc.TokenClaims{
		Subject: "sa1", TenantID: revokeTenantID, ClientID: revokeConfidential, Audience: revokeCustomRes,
	})

	got := h.post(t, "/oauth2/revoke", url.Values{"token": {token}}, revokeConfidential, revokeClientSecret)
	if got.status != http.StatusOK || !got.revoked {
		t.Fatalf("revoke = %+v, want 200 revoked:true", got)
	}
	if _, err := h.keys.VerifyAccessToken(context.Background(), token, revokeCustomRes); !errors.Is(err, oidc.ErrTokenRevoked) {
		t.Fatalf("custom-audience token err = %v, want ErrTokenRevoked", err)
	}
}

func TestRevokeRefreshToken(t *testing.T) {
	h := newRevokeHarness(t)
	ctx := context.Background()
	if err := h.refresh.Save(ctx, "rt-app1", "u1", revokeTenantID, revokePublicClient, "s1", 1, time.Now().Unix(), time.Hour); err != nil {
		t.Fatal(err)
	}

	got := h.post(t, "/oauth2/revoke", url.Values{
		"token": {"rt-app1"}, "client_id": {revokePublicClient}, "token_type_hint": {"refresh_token"},
	}, "", "")
	if got.status != http.StatusOK || !got.revoked {
		t.Fatalf("revoke = %+v, want 200 revoked:true", got)
	}
	// RFC 7009 要求幂等：重复撤销同一个 token 仍然成功，但不再声称「刚撤销」。
	again := h.post(t, "/oauth2/revoke", url.Values{
		"token": {"rt-app1"}, "client_id": {revokePublicClient}, "token_type_hint": {"refresh_token"},
	}, "", "")
	if again.status != http.StatusOK || again.revoked {
		t.Fatalf("second revoke = %+v, want 200 revoked:false", again)
	}
}

// token_type_hint 只是提示：没有 hint 时也必须能撤销 refresh token。
func TestRevokeRefreshTokenWithoutHintFallsBackToRefreshStore(t *testing.T) {
	h := newRevokeHarness(t)
	ctx := context.Background()
	if err := h.refresh.Save(ctx, "rt-nohint", "u1", revokeTenantID, revokePublicClient, "s1", 1, time.Now().Unix(), time.Hour); err != nil {
		t.Fatal(err)
	}

	got := h.post(t, "/oauth2/revoke", url.Values{
		"token": {"rt-nohint"}, "client_id": {revokePublicClient},
	}, "", "")
	if got.status != http.StatusOK || !got.revoked {
		t.Fatalf("revoke = %+v, want 200 revoked:true", got)
	}
	// 标记已写入：同一次撤销再来一遍就不会再声称新撤销。
	again := h.post(t, "/oauth2/revoke", url.Values{
		"token": {"rt-nohint"}, "client_id": {revokePublicClient},
	}, "", "")
	if again.status != http.StatusOK || again.revoked {
		t.Fatalf("second revoke = %+v, want 200 revoked:false", again)
	}
}

// 反向提示同样不能阻止撤销：access token 配 refresh_token hint 仍要撤销。
func TestRevokeTreatsTokenTypeHintAsOrderingOnly(t *testing.T) {
	h := newRevokeHarness(t)
	token := h.signAccess(t, oidc.TokenClaims{
		Subject: "u1", TenantID: revokeTenantID, ClientID: revokePublicClient, Audience: oidc.UserinfoAudience,
	})

	got := h.post(t, "/oauth2/revoke", url.Values{
		"token": {token}, "client_id": {revokePublicClient}, "token_type_hint": {"refresh_token"},
	}, "", "")
	if got.status != http.StatusOK || !got.revoked {
		t.Fatalf("revoke = %+v, want 200 revoked:true", got)
	}
	if _, err := h.keys.VerifyAccessToken(context.Background(), token, oidc.UserinfoAudience); !errors.Is(err, oidc.ErrTokenRevoked) {
		t.Fatalf("token after revoke err = %v, want ErrTokenRevoked", err)
	}
}

func TestRevokeRequiresClientAuthentication(t *testing.T) {
	h := newRevokeHarness(t)
	token := h.signAccess(t, oidc.TokenClaims{
		Subject: "u1", TenantID: revokeTenantID, ClientID: revokePublicClient, Audience: oidc.UserinfoAudience,
	})

	cases := []struct {
		name  string
		form  url.Values
		basic [2]string
	}{
		{name: "no credentials at all", form: url.Values{"token": {token}}},
		{name: "confidential client without secret", form: url.Values{"token": {token}, "client_id": {revokeConfidential}}},
		{name: "public client presenting a secret", form: url.Values{"token": {token}}, basic: [2]string{revokePublicClient, "whatever"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := h.post(t, "/oauth2/revoke", tc.form, tc.basic[0], tc.basic[1])
			if got.status != http.StatusUnauthorized || got.errCode != "invalid_client" {
				t.Fatalf("revoke = %+v, want 401 invalid_client", got)
			}
			if _, err := h.keys.VerifyAccessToken(context.Background(), token, oidc.UserinfoAudience); err != nil {
				t.Fatalf("token must stay valid after rejected caller: %v", err)
			}
		})
	}
}

func TestRevokeRejectsWrongClientSecret(t *testing.T) {
	h := newRevokeHarness(t)
	token := h.signAccess(t, oidc.TokenClaims{
		Subject: "sa1", TenantID: revokeTenantID, ClientID: revokeConfidential, Audience: revokeCustomRes,
	})

	got := h.post(t, "/oauth2/revoke", url.Values{"token": {token}}, revokeConfidential, "wrong-secret")
	if got.status != http.StatusUnauthorized || got.errCode != "invalid_client" {
		t.Fatalf("revoke = %+v, want 401 invalid_client", got)
	}
	if _, err := h.keys.VerifyAccessToken(context.Background(), token, revokeCustomRes); err != nil {
		t.Fatalf("token must stay valid: %v", err)
	}
}

// 别人的 access token 既不能被撤销，也不能通过响应差异被探测。
func TestRevokeDoesNotTouchAnotherClientsAccessToken(t *testing.T) {
	h := newRevokeHarness(t)
	token := h.signAccess(t, oidc.TokenClaims{
		Subject: "u2", TenantID: revokeTenantID, ClientID: revokeOtherClient, Audience: oidc.UserinfoAudience,
	})

	got := h.post(t, "/oauth2/revoke", url.Values{
		"token": {token}, "client_id": {revokePublicClient},
	}, "", "")
	if got.status != http.StatusOK || got.revoked {
		t.Fatalf("revoke = %+v, want 200 revoked:false", got)
	}
	if _, err := h.keys.VerifyAccessToken(context.Background(), token, oidc.UserinfoAudience); err != nil {
		t.Fatalf("other client's token must stay valid: %v", err)
	}
}

func TestRevokeDoesNotTouchAnotherClientsRefreshToken(t *testing.T) {
	h := newRevokeHarness(t)
	ctx := context.Background()
	if err := h.refresh.Save(ctx, "rt-app2", "u2", revokeTenantID, revokeOtherClient, "s2", 1, time.Now().Unix(), time.Hour); err != nil {
		t.Fatal(err)
	}

	got := h.post(t, "/oauth2/revoke", url.Values{
		"token": {"rt-app2"}, "client_id": {revokePublicClient}, "token_type_hint": {"refresh_token"},
	}, "", "")
	if got.status != http.StatusOK || got.revoked {
		t.Fatalf("revoke = %+v, want 200 revoked:false", got)
	}
	// 真正的所有者撤销时仍然是「新撤销」，说明上一步没有写任何标记。
	owned := h.post(t, "/oauth2/revoke", url.Values{
		"token": {"rt-app2"}, "client_id": {revokeOtherClient}, "token_type_hint": {"refresh_token"},
	}, "", "")
	if owned.status != http.StatusOK || !owned.revoked {
		t.Fatalf("owner revoke = %+v, want 200 revoked:true", owned)
	}
}

// 跨租户 token 即便 audience 与 client_id 都对得上，也不能被本租户调用方撤销。
func TestRevokeDoesNotTouchCrossTenantToken(t *testing.T) {
	h := newRevokeHarness(t)
	token := h.signAccess(t, oidc.TokenClaims{
		Subject: "u1", TenantID: revokeOtherTenantID, ClientID: revokePublicClient, Audience: oidc.UserinfoAudience,
	})

	got := h.post(t, "/t/"+revokeTenantID+"/oauth2/revoke", url.Values{
		"token": {token}, "client_id": {revokePublicClient},
	}, "", "")
	if got.status != http.StatusOK || got.revoked {
		t.Fatalf("revoke = %+v, want 200 revoked:false", got)
	}
	if _, err := h.keys.VerifyAccessToken(context.Background(), token, oidc.UserinfoAudience); err != nil {
		t.Fatalf("cross-tenant token must stay valid: %v", err)
	}
}

// 未知 token 在能确定身份域时仍然成功（RFC 7009 幂等），不泄露 token 是否存在。
func TestRevokeUnknownTokenIsIdempotent(t *testing.T) {
	h := newRevokeHarness(t)
	got := h.post(t, "/t/"+revokeTenantID+"/oauth2/revoke", url.Values{
		"token": {"not-a-token"}, "client_id": {revokePublicClient},
	}, "", "")
	if got.status != http.StatusOK || got.revoked {
		t.Fatalf("revoke = %+v, want 200 revoked:false", got)
	}
}

// 根端点上的不透明 token 无法推断身份域，也不能跳过调用方认证，统一 401。
func TestRevokeOpaqueTokenWithoutTenantIsRejected(t *testing.T) {
	h := newRevokeHarness(t)
	got := h.post(t, "/oauth2/revoke", url.Values{
		"token": {"not-a-token"}, "client_id": {revokePublicClient},
	}, "", "")
	if got.status != http.StatusUnauthorized || got.errCode != "invalid_client" {
		t.Fatalf("revoke = %+v, want 401 invalid_client", got)
	}
}

func TestRevokePerTenantPathResolvesTenant(t *testing.T) {
	h := newRevokeHarness(t)
	token := h.signAccess(t, oidc.TokenClaims{
		Subject: "u1", TenantID: revokeTenantID, ClientID: revokePublicClient, Audience: oidc.UserinfoAudience,
	})

	got := h.post(t, "/t/"+revokeTenantID+"/oauth2/revoke", url.Values{
		"token": {token}, "client_id": {revokePublicClient},
	}, "", "")
	if got.status != http.StatusOK || !got.revoked {
		t.Fatalf("revoke = %+v, want 200 revoked:true", got)
	}
	if _, err := h.keys.VerifyAccessToken(context.Background(), token, oidc.UserinfoAudience); !errors.Is(err, oidc.ErrTokenRevoked) {
		t.Fatalf("token after revoke err = %v, want ErrTokenRevoked", err)
	}
}

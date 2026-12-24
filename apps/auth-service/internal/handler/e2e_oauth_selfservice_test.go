package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/consent"
	authcred "github.com/iam-platform/iam/apps/auth-service/internal/credentialrevocation"
	"github.com/iam-platform/iam/apps/auth-service/internal/grpcserver"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/selfservice"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
	"github.com/iam-platform/iam/packages/go/platform/passwordhistory"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
	"github.com/pquerna/otp/totp"
)

type e2eClientStore struct {
	byKey map[string]*oidc.Client
}

func (c *e2eClientStore) GetByClientID(_ context.Context, tenantID, clientID string) (*oidc.Client, error) {
	if cl, ok := c.byKey[tenantID+":"+clientID]; ok {
		return cl, nil
	}
	return nil, oidc.ErrClientNotFound
}

type e2eStaticPerms []string

func (p e2eStaticPerms) PermissionsFor(_ context.Context, _, _ string) ([]string, error) {
	return p, nil
}

// TestE2EFullOAuth2PARConsentTokenIntrospectAuthorizeCheckAndRevoke 端到端串起完整 OAuth2 链路：
// PAR 推送 -> authorize 触发同意挑战 -> JSON 读取同意页 -> POST /oauth2/consent 批准
// -> authorization_code + PKCE 换取三件套 token -> RFC 7662 /oauth2/introspect
// -> /oauth2/authorize-check（单次验签直通真实 grpcserver.Server.AuthorizeClaims）
// -> refresh_token 轮换与旧令牌重放拦截 -> /oauth2/revoke 单次验签吊销 -> 复查失效。
func TestE2EFullOAuth2PARConsentTokenIntrospectAuthorizeCheckAndRevoke(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const (
		tenantID   = "t_e2e"
		issuer     = "https://auth.e2e.example"
		ordersAud  = "https://orders.e2e.example"
		rpClientID = "rp-web"
		rpSecret   = "rp-super-secret"
		rsClientID = "orders-rs"
		rsSecret   = "rs-super-secret"
	)

	rpHash, err := passwordhash.Default().Hash(rpSecret)
	if err != nil {
		t.Fatal(err)
	}
	rsHash, err := passwordhash.Default().Hash(rsSecret)
	if err != nil {
		t.Fatal(err)
	}
	clients := &e2eClientStore{byKey: map[string]*oidc.Client{
		tenantID + ":" + rpClientID: {
			TenantID: tenantID, ClientID: rpClientID, Name: "Orders Web App",
			ClientType: "confidential", TokenEndpointAuthMethod: "client_secret_basic",
			SecretHash: rpHash, Status: "active",
			GrantTypes:        []string{"authorization_code", "refresh_token"},
			Scopes:            []string{"openid", "profile", "orders:read"},
			ResourceAudiences: []string{ordersAud, oidc.UserinfoAudience},
			VerifiedDomains:   []string{"orders.e2e.example"},
			RedirectURIs:      []string{"https://app.e2e.example/cb"},
			RedirectURI:       "https://app.e2e.example/cb",
		},
		tenantID + ":" + rsClientID: {
			TenantID: tenantID, ClientID: rsClientID, Name: "Orders Resource Server",
			ClientType: "confidential", TokenEndpointAuthMethod: "client_secret_basic",
			SecretHash: rsHash, Status: "active",
			GrantTypes:        []string{"client_credentials"},
			Scopes:            []string{"orders:read"},
			ResourceAudiences: []string{ordersAud},
			VerifiedDomains:   []string{"orders.e2e.example"},
		},
	}}

	cfg := domain.DefaultTenantConfig()
	cfg.Auth.ConsentRequired = true
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))

	revocations := oidc.NewMemoryRevocationStore()
	sessions := sso.NewMemoryStore()
	txns := authtxn.New(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))
	sessionIss, err := sessionissue.NewWithTransactions(adm, sessions, txns)
	if err != nil {
		t.Fatal(err)
	}
	revocationSvc := platformcred.New(authcred.NewRedisSink(revocations, sessions), nil, oidc.DefaultRevocationTTL)
	keys := oidc.NewKeyManager(issuer, oidc.NewTestGate(nil, clients, revocations, ""), oidc.AdminAudience)
	keys.GenerateKey("")
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(), keys, adm, clients)

	grpcSrv := grpcserver.NewServer(grpcserver.ServerDeps{
		Verifier:     keys,
		States:       &introspectStates{},
		Sessions:     sessions,
		Admission:    adm,
		Revocation:   revocationSvc,
		Policies:     &introspectPolicy{allow: true, roles: []string{"orders-viewer"}},
		Platform:     introspectPlatform{},
		Lockouts:     introspectLockouts{},
		LockoutUsers: newMemStore(),
		Recovery:     introspectSender{},
	})

	e2eUsers := newMemStore()
	addUser(e2eUsers, "13800009999", "Str0ng!Pass")
	e2eUsers.byID["u_e2e"] = e2eUsers.byID["u1"]
	e2eUsers.byID["u_e2e"].ID = "u_e2e"
	e2eUsers.byID["u_e2e"].TenantID = tenantID
	e2eAuth := testsupport.AuthUsecase(e2eUsers, e2eUsers, captcha.NewMemoryStore(),
		lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention), adm)

	router := testsupport.OIDCRouter(testsupport.OIDCRouterOptions{
		Flow:           flow,
		Keys:           keys,
		Clients:        clients,
		Auth:           e2eAuth,
		Issuer:         issuer,
		Admission:      adm,
		Sessions:       sessions,
		SessionIss:     sessionIss,
		Revocation:     revocationSvc,
		Consents:       consent.New(&consent.MemoryStore{}),
		Permissions:    e2eStaticPerms{"orders:read"},
		Introspector:   grpcSrv,
		IntrospectAuth: handler.NewClientIntrospectAuthenticator(clients),
	})

	// 1. PAR 推送授权请求（confidential client + PKCE + 自定义 audience）
	verifier, err := oidc.GenerateCodeVerifier()
	if err != nil {
		t.Fatal(err)
	}
	parForm := url.Values{
		"tenant_id":             {tenantID},
		"client_id":             {rpClientID},
		"redirect_uri":          {"https://app.e2e.example/cb"},
		"response_type":         {"code"},
		"scope":                 {"openid profile orders:read"},
		"resource":              {ordersAud},
		"state":                 {"st-e2e-1"},
		"code_challenge":        {oidc.CodeChallenge(verifier)},
		"code_challenge_method": {"S256"},
	}
	parQuery := pushAuthorize(t, router, "", parForm, rpSecret)

	// 2. 建立用户 SSO 会话并访问 /oauth2/authorize -> 重定向到托管同意页携带 challenge
	sessCtx := domain.WithCredentialVersion(authn.WithContext(context.Background(), authn.Context{
		TenantID: tenantID, UserID: "u_e2e", Methods: []string{authn.MethodPassword},
		AuthTime: time.Now().UTC(), CredentialVersion: 1,
	}), 1)
	sess, err := sessions.Create(sessCtx, tenantID, "u_e2e", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	authReq := httptest.NewRequest(http.MethodGet, "/oauth2/authorize?"+parQuery.Encode(), nil)
	authReq.AddCookie(&http.Cookie{Name: "iam_sso", Value: sess.ID})
	authW := httptest.NewRecorder()
	router.ServeHTTP(authW, authReq)
	if authW.Code != http.StatusFound {
		t.Fatalf("authorize status = %d, want 302; body = %s", authW.Code, authW.Body.String())
	}
	consentLoc, err := url.Parse(authW.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	challenge := consentLoc.Query().Get("token")
	if challenge == "" {
		t.Fatalf("authorize redirect missing consent token: %s", authW.Header().Get("Location"))
	}

	// 3. 托管同意页通过 JSON API 读取挑战详情
	getConsentReq := httptest.NewRequest(http.MethodGet, "/api/v1/consent/challenge?token="+url.QueryEscape(challenge), nil)
	getConsentReq.AddCookie(&http.Cookie{Name: "iam_sso", Value: sess.ID})
	getConsentW := httptest.NewRecorder()
	router.ServeHTTP(getConsentW, getConsentReq)
	if getConsentW.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/consent/challenge status = %d body = %s", getConsentW.Code, getConsentW.Body.String())
	}
	var consentInfo struct {
		Data struct {
			ClientID string `json:"client_id"`
			Scopes   []struct {
				Code string `json:"code"`
			} `json:"scopes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(getConsentW.Body.Bytes(), &consentInfo); err != nil || consentInfo.Data.ClientID != rpClientID || len(consentInfo.Data.Scopes) != 3 {
		t.Fatalf("consent info = %s / %v", getConsentW.Body.String(), err)
	}

	// 4. 提交同意决定（Accept: application/json 走 pages-web JSON 契约）-> 签发授权码并返回 redirect_to
	postConsentReq := httptest.NewRequest(http.MethodPost, "/api/v1/consent/decision",
		strings.NewReader(`{"token":"`+challenge+`","approved":true,"scopes":"openid profile orders:read"}`))
	postConsentReq.Header.Set("Content-Type", "application/json")
	postConsentReq.Header.Set("Accept", "application/json")
	postConsentReq.Header.Set("X-Tenant-ID", tenantID)
	postConsentReq.AddCookie(&http.Cookie{Name: "iam_sso", Value: sess.ID})
	postConsentW := httptest.NewRecorder()
	router.ServeHTTP(postConsentW, postConsentReq)
	if postConsentW.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/consent/decision status = %d body = %s", postConsentW.Code, postConsentW.Body.String())
	}
	var decisionResp struct {
		Data struct {
			RedirectURL string `json:"redirect_url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(postConsentW.Body.Bytes(), &decisionResp); err != nil || decisionResp.Data.RedirectURL == "" {
		t.Fatalf("decision resp = %s / %v", postConsentW.Body.String(), err)
	}
	cbURL, err := url.Parse(decisionResp.Data.RedirectURL)
	if err != nil {
		t.Fatal(err)
	}
	code := cbURL.Query().Get("code")
	if code == "" || cbURL.Query().Get("state") != "st-e2e-1" {
		t.Fatalf("callback URL missing code/state: %s", decisionResp.Data.RedirectURL)
	}

	// 5. 用 authorization_code + PKCE verifier 换取 access_token / refresh_token / id_token
	tokenForm := url.Values{
		"grant_type":    {"authorization_code"},
		"tenant_id":     {tenantID},
		"client_id":     {rpClientID},
		"redirect_uri":  {"https://app.e2e.example/cb"},
		"code":          {code},
		"code_verifier": {verifier},
	}
	tokenReq := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(tokenForm.Encode()))
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenReq.SetBasicAuth(rpClientID, rpSecret)
	tokenW := httptest.NewRecorder()
	router.ServeHTTP(tokenW, tokenReq)
	if tokenW.Code != http.StatusOK {
		t.Fatalf("token exchange status = %d body = %s", tokenW.Code, tokenW.Body.String())
	}
	var tok struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		IDToken      string `json:"id_token"`
	}
	if err := json.Unmarshal(tokenW.Body.Bytes(), &tok); err != nil || tok.AccessToken == "" || tok.RefreshToken == "" || tok.IDToken == "" {
		t.Fatalf("token response incomplete: %s", tokenW.Body.String())
	}

	// 6. 资源服务器调用 RFC 7662 /oauth2/introspect -> active: true
	introspect := func(token string) (int, map[string]any) {
		form := url.Values{"tenant_id": {tenantID}, "token": {token}}
		req := httptest.NewRequest(http.MethodPost, "/oauth2/introspect", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(rsClientID, rsSecret)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		var m map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &m)
		return w.Code, m
	}
	status, introBody := introspect(tok.AccessToken)
	if status != http.StatusOK || introBody["active"] != true || introBody["sub"] != "u_e2e" {
		t.Fatalf("introspect before revoke = (%d, %v)", status, introBody)
	}

	// 7. 资源服务器调用 /oauth2/authorize-check（单次验签 -> grpcserver.Server.AuthorizeClaims）
	//    先断言越权 scope（billing:write）被 SCOPE_INSUFFICIENT 拦截，再断言已授权的 orders:read 放行。
	authorizeCheck := func(token, resource, action string) *httptest.ResponseRecorder {
		payload := `{"tenant_id":"` + tenantID + `","token":"` + token + `","audience":"` + ordersAud + `","resource":"` + resource + `","action":"` + action + `"}`
		req := httptest.NewRequest(http.MethodPost, "/oauth2/authorize-check", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		req.SetBasicAuth(rsClientID, rsSecret)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	if deniedScopeW := authorizeCheck(tok.AccessToken, "billing:write", "write"); deniedScopeW.Code != http.StatusUnauthorized || !strings.Contains(deniedScopeW.Body.String(), `"SCOPE_INSUFFICIENT"`) {
		t.Fatalf("out-of-scope authorize-check = %d %s, want 401 SCOPE_INSUFFICIENT", deniedScopeW.Code, deniedScopeW.Body.String())
	}
	checkW := authorizeCheck(tok.AccessToken, "orders:read", "read")
	if checkW.Code != http.StatusOK || !strings.Contains(checkW.Body.String(), `"allowed":true`) {
		t.Fatalf("authorize-check before revoke = %d %s", checkW.Code, checkW.Body.String())
	}

	// 8. Refresh token 轮换：第一次成功并交付新 token，重放旧 refresh token 失败
	refreshReq := func(rt string) *httptest.ResponseRecorder {
		f := url.Values{"grant_type": {"refresh_token"}, "tenant_id": {tenantID}, "client_id": {rpClientID}, "refresh_token": {rt}}
		req := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(f.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(rpClientID, rpSecret)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	refW := refreshReq(tok.RefreshToken)
	if refW.Code != http.StatusOK {
		t.Fatalf("refresh status = %d body = %s", refW.Code, refW.Body.String())
	}
	var refreshed struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(refW.Body.Bytes(), &refreshed)
	if refreshed.AccessToken == "" || refreshed.RefreshToken == tok.RefreshToken {
		t.Fatalf("refresh did not rotate token: %s", refW.Body.String())
	}
	if replayW := refreshReq(tok.RefreshToken); replayW.Code == http.StatusOK {
		t.Fatalf("replaying rotated refresh token must fail, got 200: %s", replayW.Body.String())
	}

	// 9. RP 调用 /oauth2/revoke 吊销初始 access_token（单次验签 + audienceInScope）
	revForm := url.Values{"tenant_id": {tenantID}, "token": {tok.AccessToken}, "token_type_hint": {"access_token"}}
	revReq := httptest.NewRequest(http.MethodPost, "/oauth2/revoke", strings.NewReader(revForm.Encode()))
	revReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revReq.SetBasicAuth(rpClientID, rpSecret)
	revW := httptest.NewRecorder()
	router.ServeHTTP(revW, revReq)
	if revW.Code != http.StatusOK {
		t.Fatalf("revoke status = %d body = %s", revW.Code, revW.Body.String())
	}

	// 10. 吊销后 /oauth2/introspect 返回 active:false，/oauth2/authorize-check 返回 401
	status, introAfter := introspect(tok.AccessToken)
	if status != http.StatusOK || introAfter["active"] != false {
		t.Fatalf("introspect after revoke = (%d, %v), want active=false", status, introAfter)
	}
	checkAfterW := authorizeCheck(tok.AccessToken, "orders:read", "read")
	if checkAfterW.Code != http.StatusUnauthorized {
		t.Fatalf("authorize-check after revoke = %d, want 401; body = %s", checkAfterW.Code, checkAfterW.Body.String())
	}
}

// TestE2EClientCredentialsAntiEnumerationAndRevocation 验证统一 ClientAuthenticator 的
// 反枚举语义（不存在 / 错密码 / public client 返回完全相同的 401 invalid_client）以及
// client_credentials 签发 -> 验签 -> 吊销闭环。
func TestE2EClientCredentialsAntiEnumerationAndRevocation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const (
		tenantID = "t_m2m"
		aud      = "https://billing.e2e.example"
	)
	secretHash, err := passwordhash.Default().Hash("svc-secret")
	if err != nil {
		t.Fatal(err)
	}
	clients := &e2eClientStore{byKey: map[string]*oidc.Client{
		tenantID + ":svc-billing": {
			TenantID: tenantID, ClientID: "svc-billing", Name: "Billing Service",
			ClientType: "confidential", TokenEndpointAuthMethod: "client_secret_basic",
			SecretHash: secretHash, Status: "active", ServiceAccountID: "svc_billing",
			GrantTypes: []string{"client_credentials"}, Scopes: []string{"billing:read"},
			ResourceAudiences: []string{aud}, VerifiedDomains: []string{"billing.e2e.example"},
		},
		tenantID + ":pub-spa": {
			TenantID: tenantID, ClientID: "pub-spa", Name: "Public SPA",
			ClientType: "public", TokenEndpointAuthMethod: "none", Status: "active",
			GrantTypes: []string{"authorization_code"}, Scopes: []string{"openid"},
			ResourceAudiences: []string{oidc.UserinfoAudience},
		},
	}}
	revocations := oidc.NewMemoryRevocationStore()
	sessions := sso.NewMemoryStore()
	keys := oidc.NewKeyManager("https://auth.e2e.example", oidc.NewTestGate(nil, clients, revocations, ""), oidc.AdminAudience)
	keys.GenerateKey("")
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(), keys, tenantadmission.NewStubAdmission(), clients)
	router := testsupport.OIDCRouter(testsupport.OIDCRouterOptions{
		Flow:           flow,
		Keys:           keys,
		Clients:        clients,
		Issuer:         "https://auth.e2e.example",
		Sessions:       sessions,
		Permissions:    e2eStaticPerms{"billing:read"},
		Revocation:     platformcred.New(authcred.NewRedisSink(revocations, sessions), nil, oidc.DefaultRevocationTTL),
		IntrospectAuth: handler.NewClientIntrospectAuthenticator(clients),
	})

	callM2M := func(id, secret string) *httptest.ResponseRecorder {
		form := url.Values{"grant_type": {"client_credentials"}, "scope": {"billing:read"}, "resource": {aud}}
		req := httptest.NewRequest(http.MethodPost, "/t/"+tenantID+"/oauth2/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if id != "" {
			req.SetBasicAuth(id, secret)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}

	// 反枚举：不存在、密码错误、public client 全部返回完全一致的 401 invalid_client
	bodies := make([]string, 0, 3)
	for _, tc := range []struct{ id, secret string }{
		{"unknown-client", "svc-secret"},
		{"svc-billing", "wrong-secret"},
		{"pub-spa", "svc-secret"},
	} {
		w := callM2M(tc.id, tc.secret)
		if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), `"invalid_client"`) {
			t.Fatalf("%s: status=%d body=%s, want 401 invalid_client", tc.id, w.Code, w.Body.String())
		}
		bodies = append(bodies, w.Body.String())
	}
	if bodies[0] != bodies[1] || bodies[1] != bodies[2] {
		t.Fatalf("client auth responses differ (enumeration leak): %v", bodies)
	}

	// 合法服务账户换取 token -> revoke -> introspect inactive
	okW := callM2M("svc-billing", "svc-secret")
	if okW.Code != http.StatusOK {
		t.Fatalf("valid client_credentials = %d %s", okW.Code, okW.Body.String())
	}
	var m2m struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(okW.Body.Bytes(), &m2m)
	if m2m.AccessToken == "" {
		t.Fatalf("missing access_token: %s", okW.Body.String())
	}

	revForm := url.Values{"tenant_id": {tenantID}, "token": {m2m.AccessToken}}
	revReq := httptest.NewRequest(http.MethodPost, "/oauth2/revoke", strings.NewReader(revForm.Encode()))
	revReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revReq.SetBasicAuth("svc-billing", "svc-secret")
	revW := httptest.NewRecorder()
	router.ServeHTTP(revW, revReq)
	if revW.Code != http.StatusOK {
		t.Fatalf("revoke m2m status = %d body = %s", revW.Code, revW.Body.String())
	}

	introForm := url.Values{"tenant_id": {tenantID}, "token": {m2m.AccessToken}}
	introReq := httptest.NewRequest(http.MethodPost, "/oauth2/introspect", strings.NewReader(introForm.Encode()))
	introReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	introReq.SetBasicAuth("svc-billing", "svc-secret")
	introW := httptest.NewRecorder()
	router.ServeHTTP(introW, introReq)
	if introW.Code != http.StatusOK || !strings.Contains(introW.Body.String(), `"active":false`) {
		t.Fatalf("introspect after m2m revoke = %d %s", introW.Code, introW.Body.String())
	}
}

type liveMFAFactorReader struct {
	store *mfa.MemoryStore
}

func (r liveMFAFactorReader) Factors(ctx context.Context, tenantID, userID string) (authn.Factors, error) {
	secret, err := r.store.Get(ctx, tenantID, userID)
	return authn.Factors{Password: true, TOTP: err == nil && secret != ""}, nil
}

// TestE2ECredentialLifecycleMFARecoveryAndPasswordRotation 端到端验证自服务凭据生命周期：
// 登录 -> 绑定 TOTP -> 首码确认（轮换会话）-> 再次登录触发 NEEDS_MFA
// -> 用一次性恢复码进入受限恢复（重放同一恢复码失败）-> 重新绑定 TOTP 并确认 -> 修改密码（旧密码失效，新密码可进入 MFA）。
func TestE2ECredentialLifecycleMFARecoveryAndPasswordRotation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	base := newMemStore()
	addUser(base, "13900001111", "Init!Pass123")
	users := &lifecycleMemStore{memStore: base}

	caps := captcha.NewMemoryStore()
	lock := lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention)
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.RequireMFA = true
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	mfaStore := mfa.NewMemoryStore()
	mfaMgr := mfa.NewManager("IAM E2E", mfaStore)
	challenges := mfachallenge.NewMemoryStore()
	uc := usecase.New(usecase.Deps{
		Reader:      users,
		Writer:      users,
		Captchas:    captcha.NewGate(caps),
		Lockout:     lock,
		Admission:   adm,
		Challenges:  challenges,
		Factors:     liveMFAFactorReader{store: mfaStore},
		OrgPolicies: testsupport.BaselineOrgPolicy{},
	})
	sessions := sso.NewMemoryStore()
	issuer, err := sessionissue.New(adm, sessions)
	if err != nil {
		t.Fatal(err)
	}
	ss := selfservice.New(selfservice.Deps{
		Admission:       adm,
		Policy:          uc,
		Users:           users,
		PasswordHistory: passwordhistory.New(passwordhistory.NewMemoryStore()),
		MFA:             mfaMgr,
		Transactions:    selfservice.NewMemoryTransactions(notify.NewAuditor(&notify.NoopQueue{}), nil),
		Sessions:        sessions,
		SessionIss:      issuer,
		StepUpBudget:    selfservice.NewLimiterBudget(ratelimit.NewNoop()),
		Lockouts:        lock,
		Brands:          tenantbranding.StaticReader{Config: tenantbranding.Default("t_1")},
		Renderer:        mail.NewTemplateRenderer(),
	})
	router := testsupport.AuthRouter(uc, ratelimit.NewNoop(), testsupport.AuthRouterOptions{
		Challenges:  challenges,
		SessionIss:  issuer,
		MFA:         mfaMgr,
		Subject:     handler.NewSubjectResolver(sessions, nil),
		SelfService: ss,
	})

	cookieOf := func(w *httptest.ResponseRecorder) string {
		for _, c := range w.Result().Cookies() {
			if c.Name == "iam_sso" && c.Value != "" {
				return c.Value
			}
		}
		return ""
	}

	// 1. 首次登录触发 MFA_ENROLLMENT_REQUIRED（租户强制 MFA 且未绑定）-> 受限 mfa_token 绑定 TOTP 并首码确认
	loginW := doJSONCookie(t, router, http.MethodPost, "/api/v1/auth/login",
		`{"identifier":"13900001111","password":"Init!Pass123"}`, "t_1", "")
	if loginW.Code != http.StatusUnauthorized || !strings.Contains(loginW.Body.String(), `"MFA_ENROLLMENT_REQUIRED"`) {
		t.Fatalf("initial login = %d %s, want 401 MFA_ENROLLMENT_REQUIRED", loginW.Code, loginW.Body.String())
	}
	var enrollErr struct {
		Error struct {
			Details struct {
				MFAToken string `json:"mfa_token"`
			} `json:"details"`
		} `json:"error"`
	}
	_ = json.Unmarshal(loginW.Body.Bytes(), &enrollErr)
	if enrollErr.Error.Details.MFAToken == "" {
		t.Fatalf("initial login missing enroll mfa_token: %s", loginW.Body.String())
	}

	// 2. 用受限 mfa_token 绑定 TOTP 并用实时 TOTP 码确认，拿到首个完整 SSO 会话与恢复码
	enrollW := doJSONCookie(t, router, http.MethodPost, "/api/v1/auth/mfa/enroll",
		`{"mfa_token":"`+enrollErr.Error.Details.MFAToken+`"}`, "t_1", "")
	if enrollW.Code != http.StatusOK {
		t.Fatalf("mfa enroll = %d %s", enrollW.Code, enrollW.Body.String())
	}
	var enrolled struct {
		Data struct {
			Secret        string   `json:"secret"`
			RecoveryCodes []string `json:"recovery_codes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(enrollW.Body.Bytes(), &enrolled); err != nil || enrolled.Data.Secret == "" || len(enrolled.Data.RecoveryCodes) == 0 {
		t.Fatalf("enroll body = %s / %v", enrollW.Body.String(), err)
	}
	code, err := totp.GenerateCode(enrolled.Data.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	confirmW := doJSONCookie(t, router, http.MethodPost, "/api/v1/auth/mfa/confirm",
		`{"mfa_token":"`+enrollErr.Error.Details.MFAToken+`","code":"`+code+`"}`, "t_1", "")
	if confirmW.Code != http.StatusOK {
		t.Fatalf("mfa confirm = %d %s", confirmW.Code, confirmW.Body.String())
	}
	if cookieOf(confirmW) == "" {
		t.Fatalf("mfa confirm must deliver iam_sso session cookie")
	}

	// 3. 再次用密码登录触发 NEEDS_MFA -> 用一次性恢复码验证进入受限恢复（不直接签发会话）
	//    -> 重放同一恢复码失败 -> 通过受限 mfa_token 重新绑定 TOTP 并确认后拿到新会话
	login2W := doJSONCookie(t, router, http.MethodPost, "/api/v1/auth/login",
		`{"identifier":"13900001111","password":"Init!Pass123"}`, "t_1", "")
	if login2W.Code != http.StatusUnauthorized || !strings.Contains(login2W.Body.String(), `"NEEDS_MFA"`) {
		t.Fatalf("second login with MFA enabled = %d %s, want 401 NEEDS_MFA", login2W.Code, login2W.Body.String())
	}
	var mfaErr struct {
		Error struct {
			Code    string `json:"code"`
			Details struct {
				MFAToken string `json:"mfa_token"`
			} `json:"details"`
		} `json:"error"`
	}
	_ = json.Unmarshal(login2W.Body.Bytes(), &mfaErr)
	if mfaErr.Error.Details.MFAToken == "" {
		t.Fatalf("missing mfa_token in NEEDS_MFA response: %s", login2W.Body.String())
	}
	recCode := enrolled.Data.RecoveryCodes[0]
	recW := doJSONCookie(t, router, http.MethodPost, "/api/v1/auth/mfa/verify",
		`{"mfa_token":"`+mfaErr.Error.Details.MFAToken+`","code":"`+recCode+`"}`, "t_1", "")
	if recW.Code != http.StatusUnauthorized || !strings.Contains(recW.Body.String(), `"MFA_RECOVERY_REQUIRED"`) {
		t.Fatalf("recovery verify = %d %s, want 401 MFA_RECOVERY_REQUIRED", recW.Code, recW.Body.String())
	}
	if cookieOf(recW) != "" {
		t.Fatal("recovery verify must not deliver an SSO cookie before rebinding")
	}
	var recErr struct {
		Error struct {
			Details struct {
				MFAToken string `json:"mfa_token"`
			} `json:"details"`
		} `json:"error"`
	}
	_ = json.Unmarshal(recW.Body.Bytes(), &recErr)
	if recErr.Error.Details.MFAToken == "" {
		t.Fatalf("missing recovery mfa_token: %s", recW.Body.String())
	}

	// 重放同一恢复码必须失败
	login3W := doJSONCookie(t, router, http.MethodPost, "/api/v1/auth/login",
		`{"identifier":"13900001111","password":"Init!Pass123"}`, "t_1", "")
	_ = json.Unmarshal(login3W.Body.Bytes(), &mfaErr)
	replayRecW := doJSONCookie(t, router, http.MethodPost, "/api/v1/auth/mfa/verify",
		`{"mfa_token":"`+mfaErr.Error.Details.MFAToken+`","code":"`+recCode+`"}`, "t_1", "")
	if replayRecW.Code == http.StatusOK || strings.Contains(replayRecW.Body.String(), `"MFA_RECOVERY_REQUIRED"`) {
		t.Fatalf("replaying used recovery code must fail, got %d %s", replayRecW.Code, replayRecW.Body.String())
	}

	// 用受限恢复 mfa_token 重新绑定 TOTP 并确认 -> 拿到完整 SSO 会话
	reenrollW := doJSONCookie(t, router, http.MethodPost, "/api/v1/auth/mfa/enroll",
		`{"mfa_token":"`+recErr.Error.Details.MFAToken+`"}`, "t_1", "")
	if reenrollW.Code != http.StatusOK {
		t.Fatalf("re-enroll after recovery = %d %s", reenrollW.Code, reenrollW.Body.String())
	}
	var reenrolled struct {
		Data struct {
			Secret string `json:"secret"`
		} `json:"data"`
	}
	_ = json.Unmarshal(reenrollW.Body.Bytes(), &reenrolled)
	reCode, err := totp.GenerateCode(reenrolled.Data.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	reconfirmW := doJSONCookie(t, router, http.MethodPost, "/api/v1/auth/mfa/confirm",
		`{"mfa_token":"`+recErr.Error.Details.MFAToken+`","code":"`+reCode+`"}`, "t_1", "")
	if reconfirmW.Code != http.StatusOK {
		t.Fatalf("re-confirm after recovery = %d %s", reconfirmW.Code, reconfirmW.Body.String())
	}
	sess3 := cookieOf(reconfirmW)
	if sess3 == "" {
		t.Fatalf("re-confirm missing iam_sso cookie")
	}

	// 4. 自助修改密码 -> 旧密码失效，新密码可通过第一步校验进入 NEEDS_MFA
	changeW := doJSONCookie(t, router, http.MethodPost, "/api/v1/auth/password/change",
		`{"current_password":"Init!Pass123","new_password":"Next!Pass456"}`, "t_1", sess3)
	if changeW.Code != http.StatusOK {
		t.Fatalf("password change = %d %s", changeW.Code, changeW.Body.String())
	}
	oldPwW := doJSONCookie(t, router, http.MethodPost, "/api/v1/auth/login",
		`{"identifier":"13900001111","password":"Init!Pass123"}`, "t_1", "")
	if oldPwW.Code == http.StatusOK || strings.Contains(oldPwW.Body.String(), `"NEEDS_MFA"`) {
		t.Fatalf("old password must fail auth, got %d %s", oldPwW.Code, oldPwW.Body.String())
	}
	newPwW := doJSONCookie(t, router, http.MethodPost, "/api/v1/auth/login",
		`{"identifier":"13900001111","password":"Next!Pass456"}`, "t_1", "")
	if newPwW.Code != http.StatusUnauthorized || !strings.Contains(newPwW.Body.String(), `"NEEDS_MFA"`) {
		t.Fatalf("new password should pass primary auth into NEEDS_MFA, got %d %s", newPwW.Code, newPwW.Body.String())
	}
}

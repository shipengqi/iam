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

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/sdk"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	standardoidc "github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/crypto/bcrypt"
)

type c1ClientStore struct {
	clients map[string]*handler.Client
	user    domain.User
	err     error
}

func (s *c1ClientStore) GetByClientID(_ context.Context, tenant, client string) (*handler.Client, error) {
	if s.err != nil {
		return nil, s.err
	}
	c := s.clients[client]
	if c == nil || c.TenantID != tenant {
		return nil, oidc.ErrClientNotFound
	}
	return c, nil
}
func (s *c1ClientStore) Userinfo(context.Context, string, string) (*domain.User, error) {
	return &s.user, nil
}

// c1Users adapts the fixture's authoritative user to the usecase reader seam.
type c1Users struct{ store *c1ClientStore }

func (u c1Users) GetByID(context.Context, string) (*domain.User, error) {
	return &u.store.user, nil
}
func (u c1Users) GetByPhone(context.Context, string) (*domain.User, error) {
	return nil, usecase.ErrUserNotFound
}
func (u c1Users) GetByEmail(context.Context, string) (*domain.User, error) {
	return nil, usecase.ErrUserNotFound
}
func (u c1Users) GetByUsername(context.Context, string) (*domain.User, error) {
	return nil, usecase.ErrUserNotFound
}
func (u c1Users) ExistsByPhone(context.Context, string) (bool, error) { return false, nil }
func (u c1Users) ExistsByEmail(context.Context, string) (bool, error) { return false, nil }
func (u c1Users) Create(context.Context, *domain.User) error          { return usecase.ErrUserNotFound }
func (u c1Users) RecordLogin(context.Context, string, string, time.Time) error {
	return usecase.ErrUserNotFound
}

type c1RPFixture struct {
	router  *handler.OIDCRouter
	server  *httptest.Server
	keys    *oidc.KeyManager
	clients *c1ClientStore
	cookie  *http.Cookie
	client  *handler.Client
	issuer  string
}

func c1RP(t *testing.T, confidential bool) *c1RPFixture {
	t.Helper()
	f := &c1RPFixture{}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.router.ServeHTTP(w, r) }))
	t.Cleanup(f.server.Close)
	f.issuer = f.server.URL + "/t/t_1"
	f.client = &handler.Client{TenantID: "t_1", ClientID: "rp", Status: "active", ClientType: "public", TokenEndpointAuthMethod: "none",
		RedirectURIs: []string{f.server.URL + "/rp/one?existing=kept", f.server.URL + "/rp/two"}, GrantTypes: []string{"authorization_code", "refresh_token"},
		Scopes: []string{"openid", "profile", "email", "phone"}, ResourceAudiences: []string{oidc.UserinfoAudience, oidc.AdminAudience}}
	if confidential {
		hash, err := bcrypt.GenerateFromPassword([]byte("rp-secret"), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		f.client.ClientType = "confidential"
		f.client.TokenEndpointAuthMethod = "client_secret_basic"
		f.client.SecretHash = string(hash)
	}
	other := *f.client
	other.ClientID = "other"
	other.ClientType = "public"
	other.TokenEndpointAuthMethod = "none"
	other.SecretHash = ""
	other.ResourceAudiences = []string{oidc.UserinfoAudience}
	f.clients = &c1ClientStore{clients: map[string]*handler.Client{"rp": f.client, "other": &other}, user: domain.User{ID: "u1", TenantID: "t_1", Status: "active", CredentialVersion: 1, DisplayName: "Real Profile", Email: "unverified@example.com", Phone: "+8613800000000"}}
	f.keys = oidc.NewKeyManager(f.server.URL, oidc.NewTestGate(nil, f.clients, nil, oidc.AdminAudience), oidc.AdminAudience)
	if _, err := f.keys.GenerateKey(""); err != nil {
		t.Fatal(err)
	}
	adm := tenantadmission.NewStubAdmission()
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(), f.keys, adm, f.clients)
	sessions := sso.NewMemoryStore()
	users := c1Users{store: f.clients}
	authUC := testsupport.AuthUsecase(users, users, captcha.NewMemoryStore(),
		lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention), adm)
	f.router = testsupport.OIDCRouter(testsupport.OIDCRouterOptions{
		Flow: flow, Keys: f.keys, Clients: f.clients, Auth: authUC,
		Issuer: f.server.URL, Admission: adm,
		Sessions: sessions, SessionIss: sessionissue.NewStub(sessions),
	})
	session, err := sessions.Create(domain.WithCredentialVersion(context.Background(), 1), "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	f.cookie = &http.Cookie{Name: sessionissue.CookieName, Value: session.ID}
	return f
}
func (f *c1RPFixture) authorize(t *testing.T, edits url.Values) (string, string, *httptest.ResponseRecorder) {
	t.Helper()
	verifier, _ := oidc.GenerateCodeVerifier()
	q := url.Values{"client_id": {"rp"}, "redirect_uri": {f.client.RedirectURIs[0]}, "response_type": {"code"}, "scope": {"openid profile email phone"},
		"nonce": {"original-nonce"}, "state": {"state &/# 中文"}, "code_challenge": {oidc.CodeChallenge(verifier)}, "code_challenge_method": {"S256"}}
	for k, v := range edits {
		q[k] = v
	}
	// 参数经 PAR 投递（租户默认强制）；confidential client 在 PAR 上用 Basic 认证。
	secret := ""
	if f.client.ClientType == "confidential" {
		secret = "rp-secret"
	}
	parResp := pushAuthorizeRaw(t, f.router, "/t/t_1", q, secret)
	if parResp.Code != http.StatusCreated {
		// 参数在 PAR 阶段被拒绝（RFC 9126）：直接返回错误，不产生任何回跳。
		return "", verifier, parResp
	}
	var par struct {
		RequestURI string `json:"request_uri"`
	}
	if err := json.Unmarshal(parResp.Body.Bytes(), &par); err != nil {
		t.Fatalf("PAR body: %v", err)
	}
	query := url.Values{"client_id": {q.Get("client_id")}, "request_uri": {par.RequestURI}}
	req := httptest.NewRequest("GET", "/t/t_1/oauth2/authorize?"+query.Encode(), nil)
	req.AddCookie(f.cookie)
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	location, _ := url.Parse(w.Header().Get("Location"))
	return location.Query().Get("code"), verifier, w
}
func (f *c1RPFixture) token(t *testing.T, form url.Values, secret string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("POST", "/t/t_1/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if secret != "" {
		req.SetBasicAuth(url.QueryEscape(form.Get("client_id")), url.QueryEscape(secret))
	}
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	var result map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return w, result
}
func (f *c1RPFixture) exchange(t *testing.T, code, verifier, secret string) (string, string, string) {
	t.Helper()
	w, result := f.token(t, url.Values{"grant_type": {"authorization_code"}, "client_id": {"rp"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {f.client.RedirectURIs[0]}}, secret)
	if w.Code != 200 {
		t.Fatalf("exchange: %d %s", w.Code, w.Body.String())
	}
	return result["access_token"].(string), result["id_token"].(string), result["refresh_token"].(string)
}

func TestC1IndependentZitadelRP(t *testing.T) {
	for _, confidential := range []bool{false, true} {
		t.Run(map[bool]string{false: "public", true: "confidential"}[confidential], func(t *testing.T) {
			f := c1RP(t, confidential)
			secret := ""
			if confidential {
				secret = "rp-secret"
			}
			relying, err := rp.NewRelyingPartyOIDC(context.Background(), f.issuer, "rp", secret, f.client.RedirectURIs[0], []string{"openid", "profile"}, rp.WithHTTPClient(f.server.Client()), rp.WithVerifierOpts(rp.WithNonce(func(context.Context) string { return "original-nonce" })))
			if err != nil {
				t.Fatal(err)
			}
			code, verifier, w := f.authorize(t, nil)
			if w.Code != 302 || code == "" {
				t.Fatalf("authorize: %d %s", w.Code, w.Body.String())
			}
			location, _ := url.Parse(w.Header().Get("Location"))
			if location.Query().Get("state") != "state &/# 中文" || location.Query().Get("existing") != "kept" {
				t.Fatalf("callback corruption: %s", location)
			}
			tokens, err := rp.CodeExchange[*standardoidc.IDTokenClaims](context.Background(), code, relying, rp.WithCodeVerifier(verifier))
			if err != nil {
				t.Fatal(err)
			}
			if tokens.IDTokenClaims.GetSubject() != "u1" {
				t.Fatal("RP subject mismatch")
			}
			wrong := rp.NewIDTokenVerifier(f.issuer, "rp", rp.NewRemoteKeySet(f.server.Client(), f.issuer+"/oauth2/jwks"), rp.WithNonce(func(context.Context) string { return "wrong" }))
			if _, err := rp.VerifyIDToken[*standardoidc.IDTokenClaims](context.Background(), tokens.IDToken, wrong); err == nil {
				t.Fatal("RP accepted wrong nonce")
			}
			goSDK, err := sdk.New(context.Background(), sdk.Config{Issuer: f.issuer, ClientID: "rp", ClientSecret: secret, RedirectURI: f.client.RedirectURIs[0], HTTPClient: f.server.Client()})
			if err != nil {
				t.Fatal(err)
			}
			info, err := goSDK.Userinfo(context.Background(), tokens.AccessToken)
			if err != nil {
				t.Fatal(err)
			}
			if info["sub"] != "u1" || info["name"] != "Real Profile" || info["roles"] != nil || info["email_verified"] != false || info["phone_number_verified"] != false {
				t.Fatalf("userinfo: %#v", info)
			}
			refreshed, err := goSDK.Refresh(context.Background(), tokens.RefreshToken)
			if err != nil {
				t.Fatal(err)
			}
			if refreshed.RefreshToken == tokens.RefreshToken || refreshed.Scope != "openid profile email phone" {
				t.Fatal("refresh lost original grant")
			}
		})
	}
}

func TestC1PKCEAndExactRedirectMatrix(t *testing.T) {
	f := c1RP(t, false)
	// 未知客户端在 PAR 阶段就以 invalid_client 拒绝，不产生回跳。
	_, _, unknown := f.authorize(t, url.Values{"client_id": {"unregistered"}})
	if unknown.Code != http.StatusUnauthorized || unknown.Header().Get("Location") != "" {
		t.Fatalf("unknown client must be a direct PAR rejection: %d %s", unknown.Code, unknown.Body.String())
	}
	for _, redirect := range f.client.RedirectURIs {
		code, _, w := f.authorize(t, url.Values{"redirect_uri": {redirect}})
		if w.Code != 302 || code == "" {
			t.Fatalf("registered redirect rejected: %d %s", w.Code, w.Body.String())
		}
	}
	for _, redirect := range []string{f.server.URL + "/rp/not-registered", f.client.RedirectURIs[0] + "#fragment", f.client.RedirectURIs[1] + "/"} {
		_, _, w := f.authorize(t, url.Values{"redirect_uri": {redirect}})
		if w.Code != 400 || w.Header().Get("Location") != "" {
			t.Fatalf("unsafe redirect: %d %s", w.Code, w.Body.String())
		}
	}
	// 授权参数本身不合法时由 PAR 直接拒绝（400 + 错误码），不经过 RP 回调——
	// 这正是把校验前移的收益：RP 不会为一个从未成立的请求收到错误回跳。
	for _, edits := range []url.Values{{"code_challenge_method": {"plain"}}, {"code_challenge_method": {""}}, {"scope": {"openid admin"}}, {"response_type": {"token"}}, {"resource": {"unregistered"}}, {"code_challenge": {strings.Repeat("+", 43)}}} {
		code, _, w := f.authorize(t, edits)
		if code != "" || w.Code != http.StatusBadRequest {
			t.Fatalf("invalid request accepted: %v %d %s", edits, w.Code, w.Body.String())
		}
		if w.Header().Get("Location") != "" {
			t.Fatalf("invalid request must not redirect: %v", edits)
		}
		if !strings.Contains(w.Body.String(), "error") {
			t.Fatalf("invalid request missing error code: %v %s", edits, w.Body.String())
		}
	}
	// step-up 参数不在 PAR 的校验范围内：它们在 authorize 按当前事实判定，
	// 不满足时仍以 login_required 回跳给 RP（保留原 state）。
	code, _, w := f.authorize(t, url.Values{"prompt": {"login"}})
	if code != "" || w.Code != http.StatusFound {
		t.Fatalf("step-up request should redirect: %d %s", w.Code, w.Body.String())
	}
	loc, _ := url.Parse(w.Header().Get("Location"))
	if loc.Query().Get("error") == "" || loc.Query().Get("state") != "state &/# 中文" {
		t.Fatal("invalid error callback")
	}
}

func TestC1ClientAuthenticationAndCurrentPolicy(t *testing.T) {
	for _, kind := range []string{"wrong_secret", "wrong_client", "disabled", "scope_removed", "grant_removed", "redirect_removed"} {
		t.Run(kind, func(t *testing.T) {
			f := c1RP(t, true)
			code, verifier, _ := f.authorize(t, nil)
			form := url.Values{"grant_type": {"authorization_code"}, "client_id": {"rp"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {f.client.RedirectURIs[0]}}
			secret := "rp-secret"
			switch kind {
			case "wrong_secret":
				secret = "bad"
			case "wrong_client":
				form.Set("client_id", "other")
				secret = ""
			case "disabled":
				f.client.Status = "disabled"
			case "scope_removed":
				f.client.Scopes = []string{"openid"}
			case "grant_removed":
				f.client.GrantTypes = []string{"refresh_token"}
			case "redirect_removed":
				f.client.RedirectURIs = f.client.RedirectURIs[1:]
			}
			w, result := f.token(t, form, secret)
			if w.Code < 400 || result["error"] == nil || result["data"] != nil {
				t.Fatalf("accepted %s: %d %s", kind, w.Code, w.Body.String())
			}
		})
	}
	f := c1RP(t, false)
	code, verifier, _ := f.authorize(t, nil)
	_, _, refresh := f.exchange(t, code, verifier, "")
	w, _ := f.token(t, url.Values{"grant_type": {"refresh_token"}, "client_id": {"other"}, "refresh_token": {refresh}}, "")
	if w.Code != 401 {
		t.Fatalf("wrong refresh client accepted: %d", w.Code)
	}
	w, _ = f.token(t, url.Values{"grant_type": {"refresh_token"}, "client_id": {"rp"}, "refresh_token": {refresh}}, "")
	if w.Code != 200 {
		t.Fatalf("wrong client consumed refresh: %d %s", w.Code, w.Body.String())
	}
}

func TestC1TokenPurposeAudienceAndProfileScope(t *testing.T) {
	f := c1RP(t, false)
	code, verifier, _ := f.authorize(t, url.Values{"scope": {"openid"}})
	access, id, _ := f.exchange(t, code, verifier, "")
	if _, err := f.keys.VerifyToken(context.Background(), id); err == nil {
		t.Fatal("resource accepted ID Token")
	}
	if _, err := f.keys.VerifyToken(context.Background(), access); err == nil {
		t.Fatal("management accepted userinfo audience")
	}
	for _, token := range []string{id, access} {
		req := httptest.NewRequest("GET", "/t/t_1/oauth2/userinfo", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		f.router.ServeHTTP(w, req)
		if token == id {
			if w.Code != 401 {
				t.Fatal("userinfo accepted ID Token")
			}
		} else {
			var data map[string]any
			_ = json.Unmarshal(w.Body.Bytes(), &data)
			if w.Code != 200 || len(data) != 1 || data["sub"] != "u1" {
				t.Fatalf("scope leak: %d %s", w.Code, w.Body.String())
			}
		}
	}
	code, verifier, _ = f.authorize(t, url.Values{"resource": {oidc.AdminAudience}})
	access, _, _ = f.exchange(t, code, verifier, "")
	if _, err := f.keys.VerifyToken(context.Background(), access); err != nil {
		t.Fatalf("registered management audience rejected: %v", err)
	}
	f.client.Status = "disabled"
	if _, err := f.keys.VerifyToken(context.Background(), access); err == nil {
		t.Fatal("disabled client access remains valid")
	}
	f.clients.err = response.NewAPIError(response.CodeStateUnavailable, "database unavailable", nil)
	if _, err := f.keys.VerifyToken(context.Background(), access); err != oidc.ErrRevocationUnavailable {
		t.Fatalf("state fault misclassified: %v", err)
	}
}

func TestC1RefreshPreservesOriginalGrantAndChecksCurrentPolicy(t *testing.T) {
	for _, change := range []string{"scope", "resource", "code_grant", "refresh_grant", "callback", "status"} {
		t.Run(change, func(t *testing.T) {
			f := c1RP(t, false)
			code, verifier, _ := f.authorize(t, nil)
			_, _, refresh := f.exchange(t, code, verifier, "")
			original := *f.client
			switch change {
			case "scope":
				f.client.Scopes = []string{"openid"}
			case "resource":
				f.client.ResourceAudiences = []string{oidc.AdminAudience}
			case "code_grant":
				f.client.GrantTypes = []string{"refresh_token"}
			case "refresh_grant":
				f.client.GrantTypes = []string{"authorization_code"}
			case "callback":
				f.client.RedirectURIs = f.client.RedirectURIs[1:]
			case "status":
				f.client.Status = "disabled"
			}
			form := url.Values{"grant_type": {"refresh_token"}, "client_id": {"rp"}, "refresh_token": {refresh}}
			w, _ := f.token(t, form, "")
			if w.Code < 400 {
				t.Fatalf("refreshed after %s removal", change)
			}
			*f.client = original
			w, data := f.token(t, form, "")
			if w.Code != 200 {
				t.Fatalf("policy rejection consumed original grant: %d %s", w.Code, w.Body.String())
			}
			form.Set("refresh_token", data["refresh_token"].(string))
			w, _ = f.token(t, form, "")
			if w.Code != 200 {
				t.Fatalf("second rotation lost original grant: %d %s", w.Code, w.Body.String())
			}
		})
	}
}

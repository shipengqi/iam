package federation

import (
	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion/completiontest"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"

	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/domain"
	alipay "github.com/smartwalle/alipay/v3"
)

type recordingResolver struct {
	ident *domain.FederatedIdentity
}

func (r *recordingResolver) Resolve(_ context.Context, _, _ string, ident *domain.FederatedIdentity, _ domain.IdPConfig) (*domain.User, error) {
	r.ident = ident
	return &domain.User{ID: "u_test", Status: "active", CredentialVersion: 1}, nil
}

func newSocialTestService(t *testing.T, providers map[string]*domain.IdentityProvider, resolver UserResolver) *Service {
	t.Helper()
	return NewService(
		&fakeProviderStore{providers: providers}, NewMemoryStateStore(), resolver,
		sessionissue.NewStub(sso.NewMemoryStore()), "http://localhost:18080", nil, completiontest.ForUser(&domain.User{ID: "u_test", Status: "active", CredentialVersion: 1}, tenantadmission.NewStubAdmission()),
	)
}

func socialConfig(t *testing.T, cfg domain.IdPConfig) string {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestWeChatMPFederationRoundTrip(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/sns/oauth2/access_token":
			q := r.URL.Query()
			if q.Get("appid") != "wx_app" || q.Get("secret") != "wx_secret" || q.Get("code") != "code-1" || q.Get("grant_type") != "authorization_code" {
				http.Error(w, "bad token request", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"at-1","expires_in":7200,"openid":"open-1","unionid":"union-1","scope":"snsapi_userinfo"}`))
		case "/sns/userinfo":
			if r.URL.Query().Get("access_token") != "at-1" || r.URL.Query().Get("openid") != "open-1" {
				http.Error(w, "bad userinfo request", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"openid":"open-1","unionid":"union-1","nickname":"小明","headimgurl":"https://img.example/1.png"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	resolver := &recordingResolver{}
	svc := newSocialTestService(t, map[string]*domain.IdentityProvider{
		"wechat": {
			Key: "wechat", Type: "wechat_mp", Name: "微信", Status: "active",
			Config: socialConfig(t, domain.IdPConfig{
				JITProvisioning: true,
				WeChatMP: &domain.WeChatMPIdPConfig{
					AppID: "wx_app", AppSecret: "wx_secret", APIBaseURL: server.URL,
				},
			}),
		},
	}, resolver)

	result, err := svc.Begin(context.Background(), "t_test", "wechat", "/me")
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	u, err := url.Parse(result.RedirectURL)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(u.String(), "#wechat_redirect") {
		t.Fatalf("missing wechat_redirect fragment: %s", result.RedirectURL)
	}
	if u.Query().Get("scope") != "snsapi_userinfo" || u.Query().Get("state") == "" {
		t.Fatalf("unexpected authorize URL: %s", result.RedirectURL)
	}
	state := u.Query().Get("state")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/federation/wechat/callback?code=code-1&state="+state, nil)
	user, sess, returnURL, err := svc.Callback(context.Background(), "t_test", "wechat", state, req, false)
	if err != nil {
		t.Fatalf("Callback: %v", err)
	}
	if user.ID != "u_test" || sess.Session.UserID != "u_test" || returnURL != "/me" {
		t.Fatalf("unexpected callback result: %+v %+v %s", user, sess, returnURL)
	}
	if resolver.ident == nil || resolver.ident.Subject != "union-1" || resolver.ident.DisplayName != "小明" {
		t.Fatalf("unexpected identity: %+v", resolver.ident)
	}
	if resolver.ident.Claims["openid"] != "open-1" || resolver.ident.Claims["unionid"] != "union-1" {
		t.Fatalf("unexpected claims: %+v", resolver.ident.Claims)
	}
	if _, err := svc.states.Take(context.Background(), "t_test", state); err != ErrStateInvalid {
		t.Fatal("state must be single-use")
	}
}

func TestWeChatWebFederationRoundTrip(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/sns/oauth2/access_token":
			_, _ = w.Write([]byte(`{"access_token":"at-2","openid":"open-only","scope":"snsapi_login"}`))
		case "/sns/userinfo":
			if r.URL.Query().Get("access_token") != "at-2" {
				http.Error(w, "bad token", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"openid":"open-only","nickname":"网站用户"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	resolver := &recordingResolver{}
	svc := newSocialTestService(t, map[string]*domain.IdentityProvider{
		"qr": {
			Key: "qr", Type: "wechat_web", Name: "微信扫码", Status: "active",
			Config: socialConfig(t, domain.IdPConfig{
				JITProvisioning: true,
				WeChatWeb: &domain.WeChatWebIdPConfig{
					AppID: "wx_web", AppSecret: "secret", APIBaseURL: server.URL,
				},
			}),
		},
	}, resolver)

	result, err := svc.Begin(context.Background(), "t_test", "qr", "/")
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	u, err := url.Parse(result.RedirectURL)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(u.Path, "/connect/qrconnect") || u.Query().Get("scope") != "snsapi_login" {
		t.Fatalf("unexpected QR URL: %s", result.RedirectURL)
	}
	state := u.Query().Get("state")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/federation/qr/callback?code=code-2&state="+state, nil)
	if _, _, _, err := svc.Callback(context.Background(), "t_test", "qr", state, req, false); err != nil {
		t.Fatalf("Callback: %v", err)
	}
	// 无 unionid 时以 openid 作为 subject，provider key 提供应用维度。
	if resolver.ident == nil || resolver.ident.Subject != "open-only" || resolver.ident.DisplayName != "网站用户" {
		t.Fatalf("unexpected identity: %+v", resolver.ident)
	}
}

func TestWeChatRejectsBadStateAndAPIError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"errcode":40029,"errmsg":"invalid code"}`))
	}))
	defer server.Close()

	svc := newSocialTestService(t, map[string]*domain.IdentityProvider{
		"wx": {
			Key: "wx", Type: "wechat_mp", Status: "active",
			Config: socialConfig(t, domain.IdPConfig{
				WeChatMP: &domain.WeChatMPIdPConfig{AppID: "a", AppSecret: "b", APIBaseURL: server.URL},
			}),
		},
	}, &recordingResolver{})

	result, err := svc.Begin(context.Background(), "t_test", "wx", "/")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(result.RedirectURL)
	state := u.Query().Get("state")

	// state 不匹配时回调应被拒绝，且不消耗 token 换取。
	badReq := httptest.NewRequest(http.MethodGet, "/api/v1/federation/wx/callback?code=x&state=wrong", nil)
	if _, _, _, err := svc.Callback(context.Background(), "t_test", "wx", "wrong", badReq, false); err != ErrStateInvalid {
		t.Fatalf("expected ErrStateInvalid, got %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/federation/wx/callback?code=x&state="+state, nil)
	if _, _, _, err := svc.Callback(context.Background(), "t_test", "wx", state, req, false); err == nil || !strings.Contains(err.Error(), "40029") {
		t.Fatalf("expected wechat api error, got %v", err)
	}
}

func testAlipayKeyPair(t *testing.T) (privatePEM, publicPEM string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	privatePEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv}))
	publicPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}))
	return
}

func alipaySignedResponse(t *testing.T, privatePEM, signerAppID, field string, biz map[string]any) string {
	t.Helper()
	client, err := alipay.New(signerAppID, privatePEM, false)
	if err != nil {
		t.Fatal(err)
	}
	bizBytes, err := json.Marshal(biz)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := client.SignBytes(bizBytes)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf(`{"%s":%s,"sign":%q}`, field, bizBytes, base64.StdEncoding.EncodeToString(sig))
}

func TestAlipayFederationRoundTrip(t *testing.T) {
	appPriv, aliPub := testAlipayKeyPair(t)
	wrongAliPriv, _ := testAlipayKeyPair(t)

	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Form.Get("method") {
		case "alipay.system.oauth.token":
			if r.Form.Get("code") != "auth-code-1" || r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("app_id") != "ali_app" {
				http.Error(w, "bad token request", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(alipaySignedResponse(t, appPriv, "ali_app", "alipay_system_oauth_token_response", map[string]any{
				"user_id": "2088-1", "open_id": "open-ali", "union_id": "union-ali",
				"access_token": "ali-token", "expires_in": 3600,
			})))
		case "alipay.user.info.share":
			if r.Form.Get("auth_token") != "ali-token" {
				http.Error(w, "bad auth token", http.StatusUnauthorized)
				return
			}
			signer := appPriv
			if r.Form.Get("app_auth_token") == "bad-signature" {
				signer = wrongAliPriv
			}
			_, _ = w.Write([]byte(alipaySignedResponse(t, signer, "ali_app", "alipay_user_info_share_response", map[string]any{
				"user_id": "2088-1", "nick_name": "支付宝用户", "mobile": "13800138000",
			})))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	resolver := &recordingResolver{}
	svc := newSocialTestService(t, map[string]*domain.IdentityProvider{
		"alipay": {
			Key: "alipay", Type: "alipay", Name: "支付宝", Status: "active",
			Config: socialConfig(t, domain.IdPConfig{
				JITProvisioning: true,
				Alipay: &domain.AlipayIdPConfig{
					AppID: "ali_app", PrivateKey: appPriv, AlipayPublicKey: aliPub,
					Sandbox: true, Gateway: server.URL, Scope: "auth_user",
				},
			}),
		},
	}, resolver)

	result, err := svc.Begin(context.Background(), "t_test", "alipay", "/home")
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	u, err := url.Parse(result.RedirectURL)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(u.Host, "alipaydev.com") || u.Query().Get("app_id") != "ali_app" || u.Query().Get("state") == "" {
		t.Fatalf("unexpected authorize URL: %s", result.RedirectURL)
	}
	state := u.Query().Get("state")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/federation/alipay/callback?auth_code=auth-code-1&state="+state, nil)
	user, sess, returnURL, err := svc.Callback(context.Background(), "t_test", "alipay", state, req, false)
	if err != nil {
		t.Fatalf("Callback: %v", err)
	}
	if user.ID != "u_test" || sess.Session.UserID != "u_test" || returnURL != "/home" {
		t.Fatalf("unexpected callback result: %+v %+v %s", user, sess, returnURL)
	}
	if resolver.ident == nil || resolver.ident.Subject != "2088-1" || resolver.ident.DisplayName != "支付宝用户" || resolver.ident.Phone != "13800138000" {
		t.Fatalf("unexpected identity: %+v", resolver.ident)
	}
	if resolver.ident.Claims["union_id"] != "union-ali" {
		t.Fatalf("unexpected claims: %+v", resolver.ident.Claims)
	}
}

func TestAlipayRejectsInvalidSignature(t *testing.T) {
	appPriv, aliPub := testAlipayKeyPair(t)
	wrongAliPriv, _ := testAlipayKeyPair(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Form.Get("method") == "alipay.system.oauth.token" {
			_, _ = w.Write([]byte(alipaySignedResponse(t, wrongAliPriv, "ali_app", "alipay_system_oauth_token_response", map[string]any{
				"user_id": "2088-2", "access_token": "ali-token",
			})))
			return
		}
		_, _ = w.Write([]byte(alipaySignedResponse(t, appPriv, "ali_app", "alipay_user_info_share_response", map[string]any{"user_id": "2088-2"})))
	}))
	defer server.Close()

	resolver := &recordingResolver{}
	svc := newSocialTestService(t, map[string]*domain.IdentityProvider{
		"ali": {
			Key: "ali", Type: "alipay", Status: "active",
			Config: socialConfig(t, domain.IdPConfig{
				Alipay: &domain.AlipayIdPConfig{
					AppID: "ali_app", PrivateKey: appPriv, AlipayPublicKey: aliPub,
					Sandbox: true, Gateway: server.URL,
				},
			}),
		},
	}, resolver)

	result, err := svc.Begin(context.Background(), "t_test", "ali", "/")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(result.RedirectURL)
	state := u.Query().Get("state")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/federation/ali/callback?auth_code=x&state="+state, nil)
	if _, _, _, err := svc.Callback(context.Background(), "t_test", "ali", state, req, false); err == nil {
		t.Fatal("invalid alipay signature must be rejected")
	}
	if resolver.ident != nil {
		t.Fatal("identity must not be resolved when signature verification fails")
	}
}

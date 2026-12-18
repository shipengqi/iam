package federation

import (
	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion/completiontest"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"

	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/redis/go-redis/v9"
)

// 端到端：真实 Postgres + Redis + 本地模拟微信/支付宝端点，验证
// 租户 IdP 配置读取、一次性 state、JIT 建号/身份绑定与 SSO Session 落库。
func TestE2ESocialCNProvidersWithRealInfrastructure(t *testing.T) {
	dsn := os.Getenv("E2E_DB_DSN")
	if dsn == "" {
		dsn = os.Getenv("TEST_PG_DSN")
	}
	addr := os.Getenv("E2E_REDIS_ADDR")
	if addr == "" {
		addr = os.Getenv("TEST_REDIS_ADDR")
	}
	if dsn == "" || addr == "" {
		t.Skip("E2E_DB_DSN / E2E_REDIS_ADDR not set")
	}

	wechatServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/sns/oauth2/access_token":
			_, _ = w.Write([]byte(`{"access_token":"e2e-wx-token","openid":"e2e-wx-open","unionid":"e2e-wx-union","scope":"snsapi_userinfo"}`))
		case "/sns/userinfo":
			if r.URL.Query().Get("access_token") != "e2e-wx-token" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"openid":"e2e-wx-open","unionid":"e2e-wx-union","nickname":"微信E2E","email":"e2e-wechat@example.com"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer wechatServer.Close()

	appPriv, aliPub := testAlipayKeyPair(t)
	alipayServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Form.Get("method") {
		case "alipay.system.oauth.token":
			_, _ = w.Write([]byte(alipaySignedResponse(t, appPriv, "e2e_ali_app", "alipay_system_oauth_token_response", map[string]any{
				"code": "10000", "msg": "Success",
				"user_id": "e2e-ali-user", "access_token": "e2e-ali-token", "expires_in": 3600,
			})))
		case "alipay.user.info.share":
			if r.Form.Get("auth_token") != "e2e-ali-token" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(alipaySignedResponse(t, appPriv, "e2e_ali_app", "alipay_user_info_share_response", map[string]any{
				"code": "10000", "msg": "Success",
				"user_id": "e2e-ali-user", "nick_name": "支付宝E2E", "user_name": "e2e-alipay@example.com",
			})))
		default:
			http.NotFound(w, r)
		}
	}))
	defer alipayServer.Close()

	gdb, err := db.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	defer rdb.Close()
	store := db.New(gdb)
	sessions := sso.NewRedisStore(rdb)
	ctx := context.Background()

	cases := []struct {
		key, id, providerType string
		cfg                   domain.IdPConfig
		email, subject        string
		callbackParam         string
	}{
		{
			key: "e2e-wechat", id: "idp_e2e_wechat", providerType: "wechat_mp",
			cfg: domain.IdPConfig{
				JITProvisioning: true,
				WeChatMP: &domain.WeChatMPIdPConfig{
					AppID: "e2e_wx_app", AppSecret: "e2e_wx_secret", APIBaseURL: wechatServer.URL,
				},
			},
			email: "e2e-wechat@example.com", subject: "e2e-wx-union", callbackParam: "code=e2e-wx-code",
		},
		{
			key: "e2e-alipay", id: "idp_e2e_alipay", providerType: "alipay",
			cfg: domain.IdPConfig{
				JITProvisioning: true,
				Mapping:         domain.ClaimMapping{Email: "user_name"},
				Alipay: &domain.AlipayIdPConfig{
					AppID: "e2e_ali_app", PrivateKey: appPriv, AlipayPublicKey: aliPub,
					Sandbox: true, Gateway: alipayServer.URL,
				},
			},
			email: "e2e-alipay@example.com", subject: "e2e-ali-user", callbackParam: "auth_code=e2e-ali-code",
		},
	}
	for _, tc := range cases {
		t.Run(tc.key, func(t *testing.T) {
			cleanup := func() {
				_ = gdb.Exec(`DELETE FROM identities WHERE tenant_id = 't_test' AND provider = ?`, tc.key).Error
				_ = gdb.Exec(`DELETE FROM users WHERE tenant_id = 't_test' AND email = ?`, tc.email).Error
				_ = gdb.Exec(`DELETE FROM identity_providers WHERE id = ?`, tc.id).Error
			}
			cleanup()
			defer cleanup()

			cfgJSON, _ := json.Marshal(tc.cfg)
			provider := &domain.IdentityProvider{
				ID: tc.id, TenantID: "t_test", Key: tc.key, Type: tc.providerType,
				Name: tc.key, Config: string(cfgJSON), Status: "active",
			}
			seedSpec, err := db.System("test-seed")
			if err != nil {
				t.Fatal(err)
			}
			seed, err := store.Query(ctx, seedSpec)
			if err != nil {
				t.Fatal(err)
			}
			if err := seed.Create(provider).Error; err != nil {
				t.Fatal(err)
			}
			svc := NewService(NewGormProviderStore(store), NewRedisStateStore(rdb),
				NewGormUserResolver(store), sessionissue.NewStub(sessions), "http://localhost:18080", nil, completiontest.New(usecase.NewGormUserStore(store).GetByID, tenantadmission.NewStubAdmission()))

			result, err := svc.Begin(ctx, "t_test", tc.key, "/dashboard")
			if err != nil {
				t.Fatalf("Begin: %v", err)
			}
			u, err := url.Parse(result.RedirectURL)
			if err != nil {
				t.Fatal(err)
			}
			state := u.Query().Get("state")
			if state == "" {
				t.Fatalf("missing state in %s", result.RedirectURL)
			}
			callbackReq := httptest.NewRequest(http.MethodGet,
				"/api/v1/federation/"+tc.key+"/callback?"+tc.callbackParam+"&state="+state, nil)
			user, sess, returnURL, err := svc.Callback(ctx, "t_test", tc.key, state, callbackReq, false)
			if err != nil {
				t.Fatalf("Callback: %v", err)
			}
			if !strings.EqualFold(user.Email, tc.email) || sess.Session.UserID != user.ID || returnURL != "/dashboard" {
				t.Fatalf("unexpected result: %+v %+v %s", user, sess, returnURL)
			}
			if _, err := sessions.Get(ctx, "t_test", sess.Session.ID); err != nil {
				t.Fatalf("SSO session not persisted: %v", err)
			}
			var identity domain.Identity
			if err := seed.Where("provider = ? AND external_id = ?", tc.key, tc.subject).First(&identity).Error; err != nil {
				t.Fatalf("identity binding not persisted: %v", err)
			}
			if identity.UserID != user.ID {
				t.Fatalf("identity bound to %s, want %s", identity.UserID, user.ID)
			}
		})
	}
}

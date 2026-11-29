package federation

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/redis/go-redis/v9"
)

// 端到端：真实 Postgres + Redis + 本地 OIDC IdP 完成联邦登录、JIT 建号与 SSO Session 创建。
func TestE2EFederationOIDCWithRealInfrastructure(t *testing.T) {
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
	var idpServer *httptest.Server
	idpServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer": idpServer.URL, "authorization_endpoint": idpServer.URL + "/authorize",
				"token_endpoint": idpServer.URL + "/token", "userinfo_endpoint": idpServer.URL + "/userinfo",
				"jwks_uri": idpServer.URL + "/jwks", "response_types_supported": []string{"code"},
				"subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/token":
			_, _ = w.Write([]byte(`{"access_token":"e2e-token","token_type":"Bearer","expires_in":3600}`))
		case "/userinfo":
			if r.Header.Get("Authorization") != "Bearer e2e-token" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"sub":"e2e-federation-subject","email":"e2e-federation@example.com","name":"E2E Federation"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer idpServer.Close()

	gdb, err := db.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	defer rdb.Close()
	store := db.New(gdb)
	cleanup := func() {
		_ = gdb.Exec(`DELETE FROM identities WHERE provider = 'e2e-oidc'`).Error
		_ = gdb.Exec(`DELETE FROM users WHERE email = 'e2e-federation@example.com' AND tenant_id = 't_test'`).Error
		_ = gdb.Exec(`DELETE FROM identity_providers WHERE id = 'idp_e2e'`).Error
	}
	cleanup()
	defer cleanup()

	cfgJSON, _ := json.Marshal(domain.IdPConfig{
		JITProvisioning: true, LinkByEmail: true,
		OIDC: &domain.OIDCIdPConfig{Issuer: idpServer.URL, ClientID: "e2e-client"},
	})
	provider := &domain.IdentityProvider{
		ID: "idp_e2e", TenantID: "t_test", Key: "e2e-oidc", Type: "oidc",
		Name: "E2E IdP", Config: string(cfgJSON), Status: "active",
	}
	seedSpec, err := db.System("test-seed")
	if err != nil {
		t.Fatal(err)
	}
	seed, err := store.Query(context.Background(), seedSpec)
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.Create(provider).Error; err != nil {
		t.Fatal(err)
	}
	samlProvider, err := NewSAMLProvider(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	sessions := sso.NewRedisStore(rdb)
	svc := NewService(NewGormProviderStore(store), NewRedisStateStore(rdb),
		NewGormUserResolver(store), sessionissue.NewStub(sessions), "http://localhost:18080", samlProvider)

	result, err := svc.Begin(context.Background(), "t_test", "e2e-oidc", "/dashboard")
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	u, err := url.Parse(result.RedirectURL)
	if err != nil {
		t.Fatal(err)
	}
	state := u.Query().Get("state")
	callbackReq := httptest.NewRequest(http.MethodGet,
		"/api/v1/federation/e2e-oidc/callback?code=e2e-code&state="+state, nil)
	user, sess, returnURL, err := svc.Callback(context.Background(), "t_test", "e2e-oidc", state, callbackReq)
	if err != nil {
		t.Fatalf("Callback: %v", err)
	}
	if user.Email != "e2e-federation@example.com" || sess.Session.UserID != user.ID || returnURL != "/dashboard" {
		t.Fatalf("unexpected result: %+v %+v %s", user, sess, returnURL)
	}
	if _, err := sessions.Get(context.Background(), "t_test", sess.Session.ID); err != nil {
		t.Fatalf("SSO session not persisted: %v", err)
	}
	var identity domain.Identity
	if err := seed.Where("provider = ? AND external_id = ?", "e2e-oidc", "e2e-federation-subject").First(&identity).Error; err != nil {
		t.Fatalf("identity binding not persisted: %v", err)
	}
}

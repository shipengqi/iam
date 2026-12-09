package handler_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/sdk"
	"github.com/redis/go-redis/v9"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	standardoidc "github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

func TestC1RegisteredClientPolicySQL(t *testing.T) {
	gdb, ctx, tenant, user := dbtest.New(t)
	hash, _ := bcrypt.GenerateFromPassword([]byte("secret"), bcrypt.MinCost)
	app := domain.App{ID: tenant + "-app", TenantID: tenant, ClientID: "rp", Name: "C1", Status: "active", ClientType: "confidential", TokenEndpointAuthMethod: "client_secret_basic", SecretHash: string(hash),
		RedirectURIs: `["https://rp.example/one","https://rp.example/two"]`, GrantTypes: `["authorization_code","refresh_token"]`, Scopes: `["openid","profile","email"]`, ResourceAudiences: `["iam-userinfo","iam-admin"]`, PostLogoutRedirectURIs: "[]", AllowedOrigins: "[]"}
	t.Cleanup(func() {
		if err := gdb.Exec("DELETE FROM apps WHERE tenant_id=?", tenant).Error; err != nil {
			t.Error(err)
		}
	})
	// 非机器 app 的 service_account_id 必须为 NULL（空串会撞 R-09 唯一索引）。
	// 生产经 GormAppRepository 省略该列；夹具直连 GORM 需显式 Omit。
	if err := gdb.Omit("service_account_id").Create(&app).Error; err != nil {
		t.Fatal(err)
	}
	safe := app
	safe.ID = tenant + "-safe"
	safe.ClientID = "safe"
	safe.SecretHash = ""
	safe.ClientType = "public"
	safe.TokenEndpointAuthMethod = "none"
	safe.Scopes = ""
	safe.ResourceAudiences = ""
	if err := gdb.Omit("service_account_id").Create(&safe).Error; err != nil {
		t.Fatal(err)
	}
	reader := handler.NewGormClientReader(db.New(gdb))
	defaultClient, err := reader.GetByClientID(ctx, tenant, "safe")
	if err != nil || len(defaultClient.ResourceAudiences) != 1 || defaultClient.ResourceAudiences[0] != oidc.UserinfoAudience || defaultClient.Check("authorization_code", "openid", oidc.AdminAudience) == nil {
		t.Fatal("default registration gained management audience")
	}
	client, err := reader.GetByClientID(context.Background(), tenant, "rp")
	if err != nil {
		t.Fatal(err)
	}
	if len(client.RedirectURIs) != 2 || client.Authenticate("client_secret_basic", "secret") != nil || client.Authenticate("client_secret_basic", "wrong") == nil {
		t.Fatal("registered policy lost")
	}
	if _, err := reader.GetByClientID(domain.WithTenant(context.Background(), "other"), tenant, "rp"); err == nil {
		t.Fatal("tenant context overwritten")
	}
	if err := gdb.Model(&domain.User{}).Where("id=?", user).Update("display_name", "Real C1").Error; err != nil {
		t.Fatal(err)
	}
	profile, err := reader.Userinfo(ctx, tenant, user)
	if err != nil || profile.DisplayName != "Real C1" {
		t.Fatal("profile is not authoritative")
	}
	if err := gdb.Model(&domain.App{}).Where("id=?", app.ID).Update("status", "disabled").Error; err != nil {
		t.Fatal(err)
	}
	client, err = reader.GetByClientID(ctx, tenant, "rp")
	if err != nil || client.Authenticate("client_secret_basic", "secret") == nil {
		t.Fatal("disabled client accepted")
	}
	if err := gdb.Callback().Query().Before("gorm:query").Register("c1:fault", func(tx *gorm.DB) { tx.AddError(errors.New("injected database fault")) }); err != nil {
		t.Fatal(err)
	}
	_, err = reader.GetByClientID(ctx, tenant, "rp")
	_ = gdb.Callback().Query().Remove("c1:fault")
	var api *response.APIError
	if !errors.As(err, &api) || api.HTTPStatus != 503 {
		t.Fatalf("client fault lost 503: %v", err)
	}
}

// This test talks only to separately built production processes; no handler overlay.
func TestC1ProductionIndependentRP(t *testing.T) {
	if os.Getenv("C1_AUTH_URL") == "" {
		t.Skip("production processes required")
	}
	for _, confidential := range []bool{false, true} {
		t.Run(map[bool]string{false: "public", true: "confidential"}[confidential], func(t *testing.T) { runC1Production(t, confidential) })
	}
}
func runC1Production(t *testing.T, confidential bool) {
	base := os.Getenv("C1_AUTH_URL")
	if base == "" {
		t.Skip("C1_AUTH_URL requires separately running production auth/admin")
	}
	admin := os.Getenv("C1_ADMIN_URL")
	if admin == "" {
		t.Fatal("C1_ADMIN_URL required")
	}
	gdb, ctx, tenant, user := dbtest.New(t)
	password := "C1-secure!Password1"
	hash, _ := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err := gdb.Model(&domain.User{}).Where("id=?", user).Updates(map[string]any{"password_hash": string(hash), "display_name": "Production C1", "email": user + "@example.test"}).Error; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := gdb.Exec("DELETE FROM apps WHERE tenant_id=?", tenant).Error; err != nil {
			t.Error(err)
		}
	})
	app := domain.App{ID: tenant + "-rp", TenantID: tenant, ClientID: "rp", Name: "C1 RP", Status: "active", RedirectURIs: `["http://localhost:9088/cb?existing=kept","http://localhost:9088/second"]`, GrantTypes: `["authorization_code","refresh_token"]`, Scopes: `["openid","profile","email"]`, ResourceAudiences: `["iam-userinfo","iam-admin"]`, PostLogoutRedirectURIs: "[]", AllowedOrigins: "[]"}
	secret := ""
	if confidential {
		secret = "C1-rp-secret"
		value, _ := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.MinCost)
		app.ClientType = "confidential"
		app.TokenEndpointAuthMethod = "client_secret_basic"
		app.SecretHash = string(value)
	}
	if err := gdb.Create(&app).Error; err != nil {
		t.Fatal(err)
	}
	other := app
	other.ID = tenant + "-other"
	other.ClientID = "other"
	other.ClientType = "public"
	other.TokenEndpointAuthMethod = "none"
	other.SecretHash = ""
	other.ResourceAudiences = "[\"iam-userinfo\"]"
	if err := gdb.Create(&other).Error; err != nil {
		t.Fatal(err)
	}
	// Only this fixture's scoped Redis state is removed, preserving all existing data.
	rdb := redis.NewClient(&redis.Options{Addr: os.Getenv("B1_REDIS_ADDR")})
	defer rdb.Close()
	t.Cleanup(func() {
		rdb := redis.NewClient(&redis.Options{Addr: os.Getenv("B1_REDIS_ADDR")})
		defer rdb.Close()
		for _, pattern := range []string{"iam:sso:" + tenant + ":*", "iam:sso-user:" + tenant + ":*", "iam:lockout:" + tenant + ":*"} {
			iter := rdb.Scan(context.Background(), 0, pattern, 100).Iterator()
			for iter.Next(context.Background()) {
				_ = rdb.Del(context.Background(), iter.Val()).Err()
			}
		}
		for _, pattern := range []string{"iam:oidc:code:*", "iam:oidc:refresh:*"} {
			iter := rdb.Scan(context.Background(), 0, pattern, 100).Iterator()
			for iter.Next(context.Background()) {
				raw, _ := rdb.Get(context.Background(), iter.Val()).Result()
				if strings.Contains(raw, tenant) {
					_ = rdb.Del(context.Background(), iter.Val()).Err()
				}
			}
		}
	})
	browser := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	loginBody, _ := json.Marshal(map[string]string{"identifier": user, "password": password})
	loginReq, _ := http.NewRequest("POST", base+"/api/v1/sso/login", strings.NewReader(string(loginBody)))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("X-Tenant-ID", tenant)
	loginResp, err := browser.Do(loginReq)
	if err != nil {
		t.Fatal(err)
	}
	defer loginResp.Body.Close()
	if loginResp.StatusCode != 200 {
		t.Fatalf("production SSO login status=%d", loginResp.StatusCode)
	}
	var cookie *http.Cookie
	for _, c := range loginResp.Cookies() {
		if c.Name == "iam_sso" {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("production login missing cookie")
	}
	issuer := strings.TrimRight(os.Getenv("AUTH_ISSUER"), "/") + "/t/" + tenant
	if !strings.HasPrefix(issuer, "http") {
		t.Fatal("AUTH_ISSUER required")
	}
	redirect := "http://localhost:9088/cb?existing=kept"
	nonce := "production-original-nonce"
	state := "C1 state &/# 中文"
	relying, err := rp.NewRelyingPartyOIDC(ctx, issuer, "rp", secret, redirect, []string{"openid", "profile", "email"}, rp.WithVerifierOpts(rp.WithNonce(func(context.Context) string { return nonce })))
	if err != nil {
		t.Fatal(err)
	}
	// The independent RP uses canonical issuer; HTTP endpoint addresses are not rewritten.
	authorize := func(resource string) (string, string) {
		verifier, _ := oidc.GenerateCodeVerifier()
		q := url.Values{"client_id": {"rp"}, "redirect_uri": {redirect}, "response_type": {"code"}, "scope": {"openid profile email"}, "state": {state}, "nonce": {nonce}, "code_challenge": {oidc.CodeChallenge(verifier)}, "code_challenge_method": {"S256"}, "resource": {resource}}
		// 参数经 PAR 投递；confidential client 用 client_secret_basic 认证。
		parReq, _ := http.NewRequest("POST", issuer+"/oauth2/par", strings.NewReader(q.Encode()))
		parReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if secret != "" {
			parReq.SetBasicAuth(url.QueryEscape("rp"), url.QueryEscape(secret))
		}
		parResp, err := browser.Do(parReq)
		if err != nil {
			t.Fatal(err)
		}
		var par struct {
			RequestURI string `json:"request_uri"`
		}
		_ = json.NewDecoder(parResp.Body).Decode(&par)
		parResp.Body.Close()
		if parResp.StatusCode != http.StatusCreated || par.RequestURI == "" {
			t.Fatalf("PAR failed: status=%d", parResp.StatusCode)
		}
		query := url.Values{"client_id": {"rp"}, "request_uri": {par.RequestURI}}
		req, _ := http.NewRequest("GET", issuer+"/oauth2/authorize?"+query.Encode(), nil)
		req.AddCookie(cookie)
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		loc, _ := url.Parse(resp.Header.Get("Location"))
		registered, _ := url.Parse(redirect)
		if resp.StatusCode != 302 || loc.Query().Get("code") == "" || loc.Query().Get("state") != state || loc.Query().Get("existing") != registered.Query().Get("existing") {
			t.Fatalf("production callback failed: status=%d error=%s code_present=%v state_match=%v query_preserved=%v", resp.StatusCode, loc.Query().Get("error"), loc.Query().Get("code") != "", loc.Query().Get("state") == state, loc.Query().Get("existing") == registered.Query().Get("existing"))
		}
		return loc.Query().Get("code"), verifier
	}
	code, verifier := authorize(oidc.UserinfoAudience)
	badForm := url.Values{"grant_type": {"authorization_code"}, "client_id": {"rp"}, "code": {code}, "code_verifier": {verifier + "a"}, "redirect_uri": {redirect}}
	badReq, _ := http.NewRequest("POST", issuer+"/oauth2/token", strings.NewReader(badForm.Encode()))
	badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if confidential {
		badReq.SetBasicAuth("rp", secret)
	}
	badResp, err := browser.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != 400 || badResp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("production accepted wrong PKCE or cached sensitive error")
	}
	if confidential {
		form := url.Values{"grant_type": {"authorization_code"}, "client_id": {"rp"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {redirect}}
		req, _ := http.NewRequest("POST", issuer+"/oauth2/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("rp", "wrong-secret")
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatal("production accepted wrong secret")
		}
	}
	tokens, err := rp.CodeExchange[*standardoidc.IDTokenClaims](ctx, code, relying, rp.WithCodeVerifier(verifier))
	if err != nil {
		t.Fatal(err)
	}
	if tokens.IDTokenClaims.GetSubject() != user {
		t.Fatal("RP subject mismatch")
	}
	info, err := rp.Userinfo[*standardoidc.UserInfo](ctx, tokens.AccessToken, "Bearer", user, relying)
	if err != nil || info.Subject != user {
		t.Fatalf("independent userinfo failed: %v", err)
	}
	goSDK, err := sdk.New(ctx, sdk.Config{Issuer: issuer, ClientID: "rp", ClientSecret: secret, RedirectURI: redirect})
	if err != nil {
		t.Fatal(err)
	}
	wrongSDK, err := sdk.New(ctx, sdk.Config{Issuer: issuer, ClientID: "other", RedirectURI: redirect})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrongSDK.Refresh(ctx, tokens.RefreshToken); err == nil {
		t.Fatal("production accepted wrong refresh client")
	}
	refreshed, err := goSDK.Refresh(ctx, tokens.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if refreshed.Scope != "openid profile email" {
		t.Fatal("refresh lost scope")
	}
	for _, change := range []struct{ field, before, after string }{
		{"scopes", app.Scopes, "[\"openid\"]"},
		{"grant_types", app.GrantTypes, "[\"authorization_code\"]"},
		{"grant_types", app.GrantTypes, "[\"refresh_token\"]"},
		{"redirect_uris", app.RedirectURIs, "[\"http://localhost:9088/second\"]"},
		{"resource_audiences", app.ResourceAudiences, "[\"iam-admin\"]"},
	} {
		if err := gdb.Model(&domain.App{}).Where("id=?", app.ID).Update(change.field, change.after).Error; err != nil {
			t.Fatal(err)
		}
		if _, err := goSDK.Refresh(ctx, refreshed.RefreshToken); err == nil {
			t.Fatalf("production refresh ignored current %s", change.field)
		}
		if err := gdb.Model(&domain.App{}).Where("id=?", app.ID).Update(change.field, change.before).Error; err != nil {
			t.Fatal(err)
		}
	}
	if _, err := goSDK.Refresh(ctx, refreshed.RefreshToken); err != nil {
		t.Fatal("current-policy rejection consumed refresh credential")
	}
	originalRedirect := redirect
	redirect = "http://localhost:9088/second"
	secondCode, secondVerifier := authorize(oidc.UserinfoAudience)
	secondSDK, err := sdk.New(ctx, sdk.Config{Issuer: issuer, ClientID: "rp", ClientSecret: secret, RedirectURI: redirect})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := secondSDK.Exchange(ctx, secondCode, secondVerifier, nonce); err != nil {
		t.Fatal("second registered callback failed")
	}
	redirect = originalRedirect
	checkAdmin := func(token string, expected int) {
		req, _ := http.NewRequest("GET", admin+"/api/v1/users", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-Tenant-ID", tenant)
		resp, err := browser.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != expected {
			t.Fatalf("admin audience gate: status=%d expected=%d", resp.StatusCode, expected)
		}
	}
	checkAdmin(tokens.IDToken, 401)
	checkAdmin(tokens.AccessToken, 401)
	code, verifier = authorize(oidc.AdminAudience)
	management, err := goSDK.Exchange(ctx, code, verifier, nonce)
	if err != nil {
		t.Fatal(err)
	}
	// An audience permits authentication; this fixture has no role, so authorization is 403.
	checkAdmin(management.AccessToken, 403)
	if err := gdb.Model(&domain.App{}).Where("id=?", app.ID).Update("status", "disabled").Error; err != nil {
		t.Fatal(err)
	}
	checkAdmin(management.AccessToken, 401)
	if _, err := goSDK.Refresh(ctx, management.RefreshToken); err == nil {
		t.Fatal("disabled client refreshed")
	}
	t.Log("production password login, independent RP discovery/code/nonce/state/userinfo/refresh, management purpose/audience/current-client gates passed")
}

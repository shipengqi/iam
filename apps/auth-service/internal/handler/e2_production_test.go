package handler_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/backchannel"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/bcrypt"
)

// TestE2ProductionLogout drives a separately running formal auth binary with
// exact RP-initiated logout and a real local RP registered for Back-Channel.
// It proves that the hinted session is closed, an independent session survives,
// and a signed notification is delivered (with an observable retry).
func TestE2ProductionLogout(t *testing.T) {
	base := os.Getenv("E2_AUTH_URL")
	issuer := os.Getenv("AUTH_ISSUER")
	if base == "" || issuer == "" {
		t.Skip("E2_AUTH_URL and AUTH_ISSUER require a separately running production auth")
	}
	gdb, ctx, tenant, user := dbtest.New(t)
	store := db.New(gdb)
	password := "E2-secure!Password1"
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := gdb.Model(&domain.User{}).Where("id = ?", user).Updates(map[string]any{
		"password_hash": string(hash), "email": user + "@example.test", "display_name": "E2 Production",
	}).Error; err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var delivered []string
	rp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/backchannel" || r.Method != http.MethodPost {
			t.Errorf("unexpected back-channel request: %s %s", r.Method, r.URL.Path)
		}
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse form: %v", err)
		}
		mu.Lock()
		delivered = append(delivered, r.PostForm.Get("logout_token"))
		attempt := len(delivered)
		mu.Unlock()
		if attempt == 1 {
			// A transient RP failure must be retried by the auth process.
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer rp.Close()

	clientID := "e2-prod-rp-" + tenant
	redirectURI := rp.URL + "/cb"
	logoutURI := rp.URL + "/bye"
	app := domain.App{
		ID: "app-" + clientID, TenantID: tenant, ClientID: clientID, Name: "E2 production RP",
		ClientType: "public", TokenEndpointAuthMethod: "none", Status: "active",
		RedirectURIs:                     `["` + redirectURI + `"]`,
		PostLogoutRedirectURIs:           `["` + logoutURI + `"]`,
		BackChannelLogoutURI:             rp.URL + "/backchannel",
		BackChannelLogoutSessionRequired: true,
		GrantTypes:                       `["authorization_code","refresh_token"]`,
		Scopes:                           `["openid","profile"]`,
		ResourceAudiences:                `["iam-userinfo"]`,
		AllowedOrigins:                   `[]`,
		CreatedAt:                        time.Now().UTC(),
		UpdatedAt:                        time.Now().UTC(),
	}
	if err := gdb.Create(&app).Error; err != nil {
		t.Fatalf("register production RP: %v", err)
	}
	t.Cleanup(func() {
		_ = gdb.Exec("DELETE FROM apps WHERE tenant_id = ?", tenant).Error
		if rdbAddr := os.Getenv("B1_REDIS_ADDR"); rdbAddr != "" {
			rdb := redis.NewClient(&redis.Options{Addr: rdbAddr})
			for _, pattern := range []string{
				"iam:sso:" + tenant + ":*", "iam:sso-user:" + tenant + ":*",
				"iam:sso-clients:" + tenant + ":*", "iam:oidc:code:*", "iam:oidc:refresh:*",
			} {
				iter := rdb.Scan(context.Background(), 0, pattern, 100).Iterator()
				for iter.Next(context.Background()) {
					_ = rdb.Del(context.Background(), iter.Val()).Err()
				}
			}
			_ = rdb.Close()
		}
	})

	keys := oidc.NewKeyManager(issuer, oidc.NewTestGate(nil, nil, nil, ""))
	if _, err := oidc.EnsureActiveKey(ctx, keys, oidc.NewGormKeyStore(store)); err != nil {
		t.Fatalf("load production signing keys: %v", err)
	}
	browser := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}

	type session struct {
		cookie    *http.Cookie
		idToken   string
		access    string
		sessionID string
	}
	newSession := func(label string) session {
		t.Helper()
		loginBody, _ := json.Marshal(map[string]string{"identifier": user, "password": password})
		loginReq, _ := http.NewRequest("POST", base+"/api/v1/sso/login", bytes.NewReader(loginBody))
		loginReq.Header.Set("Content-Type", "application/json")
		loginReq.Header.Set("X-Tenant-ID", tenant)
		loginResp, err := browser.Do(loginReq)
		if err != nil {
			t.Fatal(err)
		}
		loginResp.Body.Close()
		if loginResp.StatusCode != http.StatusOK {
			t.Fatalf("%s login status=%d", label, loginResp.StatusCode)
		}
		var cookie *http.Cookie
		for _, c := range loginResp.Cookies() {
			if c.Name == sessionissue.CookieName {
				cookie = c
			}
		}
		if cookie == nil {
			t.Fatalf("%s login missing SSO cookie", label)
		}
		verifier := label + "Verifier0123456789abcdefghijklmnopqrstuvwxyzABCDEFG"
		sum := sha256.Sum256([]byte(verifier))
		q := url.Values{
			"client_id": {clientID}, "redirect_uri": {redirectURI}, "response_type": {"code"},
			"scope": {"openid profile"}, "state": {label + " &/# 中文"}, "nonce": {label + "-nonce"},
			"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
			"resource": {oidc.UserinfoAudience},
		}
		// 授权参数必须经 PAR 投递（租户默认强制）；public client 以 client_id 认证。
		parReq, _ := http.NewRequest("POST", strings.TrimRight(issuer, "/")+"/t/"+tenant+"/oauth2/par", strings.NewReader(q.Encode()))
		parReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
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
			t.Fatalf("%s PAR failed: status=%d", label, parResp.StatusCode)
		}
		query := url.Values{"client_id": {clientID}, "request_uri": {par.RequestURI}}
		authorize, _ := http.NewRequest("GET", strings.TrimRight(issuer, "/")+"/t/"+tenant+"/oauth2/authorize?"+query.Encode(), nil)
		authorize.AddCookie(cookie)
		authResp, err := browser.Do(authorize)
		if err != nil {
			t.Fatal(err)
		}
		authResp.Body.Close()
		loc, _ := url.Parse(authResp.Header.Get("Location"))
		code := loc.Query().Get("code")
		if authResp.StatusCode != http.StatusFound || code == "" {
			t.Fatalf("%s authorize failed: status=%d error=%s", label, authResp.StatusCode, loc.Query().Get("error"))
		}
		form := url.Values{"grant_type": {"authorization_code"}, "client_id": {clientID}, "code": {code},
			"code_verifier": {verifier}, "redirect_uri": {redirectURI}}
		tokenReq, _ := http.NewRequest("POST", strings.TrimRight(issuer, "/")+"/t/"+tenant+"/oauth2/token", strings.NewReader(form.Encode()))
		tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		tokenResp, err := browser.Do(tokenReq)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(tokenResp.Body)
		tokenResp.Body.Close()
		if tokenResp.StatusCode != http.StatusOK {
			t.Fatalf("%s token exchange status=%d body=%s", label, tokenResp.StatusCode, body)
		}
		var tokens struct {
			AccessToken string `json:"access_token"`
			IDToken     string `json:"id_token"`
		}
		if err := json.Unmarshal(body, &tokens); err != nil {
			t.Fatal(err)
		}
		claims, err := keys.VerifyIDToken(ctx, tokens.IDToken, clientID)
		if err != nil || claims.SessionID == "" {
			t.Fatalf("%s invalid ID token: %v", label, err)
		}
		return session{cookie: cookie, idToken: tokens.IDToken, access: tokens.AccessToken, sessionID: claims.SessionID}
	}

	first := newSession("E2first")
	second := newSession("E2second")
	if first.sessionID == second.sessionID {
		t.Fatal("two browsers must create independent sessions")
	}

	e2State := "bye &/# 中文"
	q := url.Values{
		"id_token_hint": {first.idToken}, "client_hint": {clientID},
		"post_logout_redirect_uri": {logoutURI}, "state": {e2State},
	}
	logoutReq, _ := http.NewRequest("GET", base+"/oauth2/end_session?"+q.Encode(), nil)
	logoutResp, err := browser.Do(logoutReq)
	if err != nil {
		t.Fatal(err)
	}
	logoutResp.Body.Close()
	if logoutResp.StatusCode != http.StatusFound {
		t.Fatalf("end_session status=%d", logoutResp.StatusCode)
	}
	loc, err := url.Parse(logoutResp.Header.Get("Location"))
	if err != nil || loc.String() != logoutURI+"?state="+url.QueryEscape(e2State) {
		t.Fatalf("logout redirect = %q, want exact callback with state", logoutResp.Header.Get("Location"))
	}

	// The hinted session's access token is immediately invalid; the other
	// browser's independent session keeps working (ADR-0006).
	revokedReq, _ := http.NewRequest("GET", strings.TrimRight(issuer, "/")+"/oauth2/userinfo", nil)
	revokedReq.Header.Set("Authorization", "Bearer "+first.access)
	revokedResp, err := browser.Do(revokedReq)
	if err != nil {
		t.Fatal(err)
	}
	revokedResp.Body.Close()
	if revokedResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked access token status=%d, want 401", revokedResp.StatusCode)
	}
	otherReq, _ := http.NewRequest("GET", strings.TrimRight(issuer, "/")+"/oauth2/userinfo", nil)
	otherReq.Header.Set("Authorization", "Bearer "+second.access)
	otherResp, err := browser.Do(otherReq)
	if err != nil {
		t.Fatal(err)
	}
	otherResp.Body.Close()
	if otherResp.StatusCode != http.StatusOK {
		t.Fatalf("independent session status=%d, want 200", otherResp.StatusCode)
	}

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		count := len(delivered)
		mu.Unlock()
		if count >= 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(delivered) < 2 {
		t.Fatalf("back-channel retry not observed: deliveries=%d", len(delivered))
	}
	firstJTI := ""
	for i, token := range delivered {
		claims, err := keys.VerifyLogoutToken(ctx, token, clientID)
		if err != nil {
			t.Fatalf("production logout token invalid: %v", err)
		}
		t.Logf("delivery %d jti=%s sid=%s subject=%s", i+1, claims.JTI, claims.SessionID, claims.Subject)
		if claims.Subject != user || claims.SessionID != first.sessionID {
			t.Fatalf("unexpected back-channel claims: %+v", claims)
		}
		if i == 0 {
			firstJTI = claims.JTI
		} else if claims.JTI != firstJTI {
			t.Fatal("retry must reuse the same jti so the RP can be idempotent")
		}
	}
	if firstJTI == "" {
		t.Fatal("no verified logout token was delivered")
	}
	if rdbAddr := os.Getenv("B1_REDIS_ADDR"); rdbAddr != "" {
		rdb := redis.NewClient(&redis.Options{Addr: rdbAddr})
		defer rdb.Close()
		n := backchannel.New(rdb, keys)
		pending, active, failed, err := n.Stats(ctx)
		if err != nil || pending != 0 || active != 0 || failed != 0 {
			t.Fatalf("back-channel queue not drained: pending=%d active=%d failed=%d err=%v", pending, active, failed, err)
		}
	}
}

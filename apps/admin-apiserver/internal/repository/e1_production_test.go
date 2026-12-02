package repository_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/bcrypt"
)

// TestE1ProductionClientLogin drives a separately built formal auth process
// with a client that was registered through the same admin AppService used by
// POST /api/v1/apps. It closes O09's "new application can actually sign in"
// requirement without a handler overlay.
func TestE1ProductionClientLogin(t *testing.T) {
	base := os.Getenv("E1_AUTH_URL")
	issuer := os.Getenv("AUTH_ISSUER")
	if base == "" || issuer == "" {
		t.Skip("E1_AUTH_URL and AUTH_ISSUER require separately running production auth")
	}
	gdb, ctx, tenant, user := dbtest.New(t)
	store := db.New(gdb)
	appSvc := service.NewAppService(repository.NewGormAppRepository(store))
	password := "E1-secure!Password1"
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := gdb.Model(&domain.User{}).Where("id = ?", user).Updates(map[string]any{
		"password_hash": string(hash), "email": user + "@example.test", "display_name": "E1 Production",
	}).Error; err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		// apps is not in dbtest's table list; remove runtime clients before the
		// tenant fixture row is deleted.
		if err := gdb.Exec("DELETE FROM apps WHERE tenant_id = ?", tenant).Error; err != nil {
			t.Error(err)
		}
		if rdbAddr := os.Getenv("B1_REDIS_ADDR"); rdbAddr != "" {
			rdb := redis.NewClient(&redis.Options{Addr: rdbAddr})
			for _, pattern := range []string{"iam:sso:" + tenant + ":*", "iam:sso-user:" + tenant + ":*", "iam:oidc:code:*", "iam:oidc:refresh:*"} {
				iter := rdb.Scan(context.Background(), 0, pattern, 100).Iterator()
				for iter.Next(context.Background()) {
					raw, _ := rdb.Get(context.Background(), iter.Val()).Result()
					if strings.Contains(pattern, tenant) || strings.Contains(raw, tenant) {
						_ = rdb.Del(context.Background(), iter.Val()).Err()
					}
				}
			}
			_ = rdb.Close()
		}
	})

	browser := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	for _, confidential := range []bool{false, true} {
		t.Run(map[bool]string{false: "public", true: "confidential"}[confidential], func(t *testing.T) {
			clientID := "e1-rp-" + map[bool]string{false: "public", true: "confidential"}[confidential]
			clientType, authMethod := "public", "none"
			secret := ""
			if confidential {
				clientType, authMethod = "confidential", "client_secret_basic"
			}
			_, app, err := appSvc.Create(ctx, service.AppCreateInput{
				Name: "E1 runtime RP", ClientID: clientID, ClientType: clientType,
				TokenEndpointAuthMethod: authMethod,
				RedirectURIs:            []string{"http://localhost:9088/cb"},
			})
			if err != nil {
				t.Fatalf("register runtime client: %v", err)
			}
			t.Cleanup(func() { _ = appSvc.Delete(context.Background(), app.ID) })
			if confidential {
				// Create returns the plaintext secret only in admin HTTP; recover a
				// fresh one here via the service so the test can authenticate.
				secret, err = appSvc.RotateSecret(ctx, app.ID)
				if err != nil {
					t.Fatal(err)
				}
			}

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
				t.Fatalf("login status=%d for newly registered app flow", loginResp.StatusCode)
			}
			var cookie *http.Cookie
			for _, c := range loginResp.Cookies() {
				if c.Name == "iam_sso" {
					cookie = c
				}
			}
			if cookie == nil {
				t.Fatal("production login missing iam_sso cookie")
			}

			verifier := "E1Verifier0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJ"
			sum := sha256.Sum256([]byte(verifier))
			challenge := base64.RawURLEncoding.EncodeToString(sum[:])
			q := url.Values{
				"client_id": {clientID}, "redirect_uri": {"http://localhost:9088/cb"},
				"response_type": {"code"}, "scope": {"openid profile"},
				"state": {"e1-state &/# 中文"}, "nonce": {"e1-original-nonce"},
				"code_challenge": {challenge}, "code_challenge_method": {"S256"},
				"resource": {"iam-userinfo"},
			}
			authReq, _ := http.NewRequest("GET", strings.TrimRight(issuer, "/")+"/t/"+tenant+"/oauth2/authorize?"+q.Encode(), nil)
			authReq.AddCookie(cookie)
			authResp, err := browser.Do(authReq)
			if err != nil {
				t.Fatal(err)
			}
			authResp.Body.Close()
			loc, _ := url.Parse(authResp.Header.Get("Location"))
			code := loc.Query().Get("code")
			if authResp.StatusCode != http.StatusFound || code == "" || loc.Query().Get("state") != "e1-state &/# 中文" {
				t.Fatalf("authorize failed: status=%d error=%s", authResp.StatusCode, loc.Query().Get("error"))
			}

			form := url.Values{"grant_type": {"authorization_code"}, "client_id": {clientID}, "code": {code},
				"code_verifier": {verifier}, "redirect_uri": {"http://localhost:9088/cb"}}
			tokenReq, _ := http.NewRequest("POST", strings.TrimRight(issuer, "/")+"/t/"+tenant+"/oauth2/token", strings.NewReader(form.Encode()))
			tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if secret != "" {
				tokenReq.SetBasicAuth(clientID, secret)
			}
			tokenResp, err := browser.Do(tokenReq)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(tokenResp.Body)
			tokenResp.Body.Close()
			if tokenResp.StatusCode != http.StatusOK {
				t.Fatalf("token exchange status=%d body=%s", tokenResp.StatusCode, body)
			}
			var tokens struct {
				AccessToken string `json:"access_token"`
				IDToken     string `json:"id_token"`
			}
			if err := json.Unmarshal(body, &tokens); err != nil || tokens.AccessToken == "" || tokens.IDToken == "" {
				t.Fatalf("token response invalid: %s err=%v", body, err)
			}

			infoReq, _ := http.NewRequest("GET", strings.TrimRight(issuer, "/")+"/t/"+tenant+"/oauth2/userinfo", nil)
			infoReq.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
			infoResp, err := browser.Do(infoReq)
			if err != nil {
				t.Fatal(err)
			}
			infoBody, _ := io.ReadAll(infoResp.Body)
			infoResp.Body.Close()
			if infoResp.StatusCode != http.StatusOK || !strings.Contains(string(infoBody), user) {
				t.Fatalf("userinfo failed: status=%d body=%s", infoResp.StatusCode, infoBody)
			}

			// P1-05: suspension must be visible on reload and block a fresh login.
			// This test has no admin gRPC revocation sink, so it writes the same
			// authoritative status column directly; service mapping is covered by
			// the E1 unit/real-database suites.
			if err := gdb.Model(&domain.User{}).Where("id = ?", user).
				Update("status", domain.AccountSuspended).Error; err != nil {
				t.Fatal(err)
			}
			blocked, _ := json.Marshal(map[string]string{"identifier": user, "password": password})
			blockReq, _ := http.NewRequest("POST", base+"/api/v1/sso/login", bytes.NewReader(blocked))
			blockReq.Header.Set("Content-Type", "application/json")
			blockReq.Header.Set("X-Tenant-ID", tenant)
			blockResp, err := browser.Do(blockReq)
			if err != nil {
				t.Fatal(err)
			}
			blockResp.Body.Close()
			if blockResp.StatusCode == http.StatusOK {
				t.Fatal("suspended account must not sign in again")
			}
			if err := gdb.Model(&domain.User{}).Where("id = ?", user).
				Update("status", domain.AccountActive).Error; err != nil {
				t.Fatal(err)
			}
		})
	}
}

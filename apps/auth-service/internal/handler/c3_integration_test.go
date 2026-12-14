package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	authcred "github.com/iam-platform/iam/apps/auth-service/internal/credentialrevocation"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/redis/go-redis/v9"
	"gorm.io/gorm"
)

// TestC3RealDependencies 在真实 PostgreSQL + Redis 下验收 C3 指定边界：
// 显式撤销范围、持久代际、原认证贯穿 code/refresh，以及刷新条件提交/同次回取。
// 本机未配置 B1_REDIS_ADDR 时报失败（不静默跳过）。
func TestC3RealDependencies(t *testing.T) {
	gdb, _, tid, uid := dbtest.New(t)
	addr := os.Getenv("B1_REDIS_ADDR")
	if addr == "" {
		t.Fatal("B1_REDIS_ADDR is required for C3 real dependency verification")
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	defer rdb.Close()
	ctx := context.Background()
	authCtx := oidc.WithClientAuthentication(ctx, tid, "c3-rp", "none", "")
	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Fatalf("redis unavailable: %v", err)
	}

	setC3Policy(t, gdb, tid, `{"require_mfa":false,"sso_enabled":true}`, 3)
	if err := gdb.Model(&domain.User{}).Where("id = ?", uid).Updates(map[string]any{
		"status": domain.AccountActive, "credential_version": 1,
	}).Error; err != nil {
		t.Fatal(err)
	}
	app := domain.App{
		ID: "app_c3", TenantID: tid, ClientID: "c3-rp", Status: "active",
		ClientType: "public", TokenEndpointAuthMethod: "none", Name: "C3 RP",
		RedirectURIs: `["https://rp.example.com/cb"]`, GrantTypes: `["authorization_code","refresh_token"]`,
		Scopes: `["openid","profile"]`, ResourceAudiences: `["iam-userinfo"]`,
		PostLogoutRedirectURIs: "[]", AllowedOrigins: "[]",
	}
	if err := gdb.Create(&app).Error; err != nil {
		t.Fatalf("client fixture: %v", err)
	}
	t.Cleanup(func() {
		_ = gdb.Where("tenant_id = ?", tid).Delete(&domain.App{}).Error
		_ = gdb.Where("tenant_id = ?", tid).Delete(&domain.Authenticator{}).Error
	})
	cleanRedisKeys(t, rdb, tid, uid)

	database := db.New(gdb)
	state := credentialstate.New(database)
	admission := tenantadmission.NewService(tenantadmission.NewGormTenantSource(database), os.Getenv("AUTH_REGION"), 0)
	users := usecase.NewGormUserStore(database)
	uc := testsupport.AuthUsecase(users, users, captcha.NewMemoryStore(),
		lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention), admission)
	sessions := sso.NewVersionedStore(sso.NewRedisStore(rdb), state)
	issuer, err := sessionissue.NewWithTransactions(admission, sessions,
		authtxn.New(onetime.New(onetime.NewRedisBackend(rdb), onetime.DefaultMaxAttempts)))
	if err != nil {
		t.Fatal(err)
	}

	clients := handler.NewGormClientReader(database)
	revocations := oidc.NewRedisRevocationStore(rdb)
	gate := oidc.NewGate(state, clients, revocations, oidc.AdminAudience)
	keys := oidc.NewKeyManager("https://auth.example.com", gate, oidc.AdminAudience)
	if _, err := keys.GenerateKey(""); err != nil {
		t.Fatal(err)
	}
	credRevocation := platformcred.New(authcred.NewRedisSink(revocations, sessions, state), nil, oidc.DefaultRevocationTTL)
	one := onetime.New(onetime.NewRedisBackend(rdb), onetime.DefaultMaxAttempts)
	refreshStore := oidc.NewVersionedRefreshStore(one, credRevocation, gate, oidc.NewRedisCommitBackend(rdb))
	flow := oidc.NewFlow(oidc.NewRedisCodeStore(rdb), refreshStore, keys, admission, clients)

	router := testsupport.OIDCRouter(testsupport.OIDCRouterOptions{
		Flow: flow, Keys: keys, Clients: clients, Auth: uc,
		Issuer: "https://auth.example.com", Admission: admission,
		Sessions: sessions, SessionIss: issuer, Revocation: credRevocation,
	})

	type device struct {
		// sessionID is the HttpOnly cookie secret; handle is the public ID
		// embedded in tokens and used for revocation.
		sessionID     string
		sessionHandle string
		accessToken   string
		refresh       string
	}
	newDevice := func(label string, cv int64) device {
		t.Helper()
		sess, err := sessions.Create(domain.WithCredentialVersion(ctx, cv), tid, uid, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		verifier, err := oidc.GenerateCodeVerifier()
		if err != nil {
			t.Fatal(err)
		}
		req := oidc.AuthRequest{
			ClientID: "c3-rp", RedirectURI: "https://rp.example.com/cb", ResponseType: "code",
			Scope: "openid profile", Resource: oidc.UserinfoAudience, State: label, Nonce: label,
			TenantID: tid, SessionID: sess.Handle, CredentialVersion: cv,
			CodeChallenge: oidc.CodeChallenge(verifier), CodeChallengeMethod: "S256",
		}
		callback, err := flow.Authorize(domain.WithCredentialVersion(ctx, cv), req, uid)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := url.Parse(callback)
		if err != nil {
			t.Fatal(err)
		}
		tokens, err := flow.Exchange(authCtx, parsed.Query().Get("code"), verifier, "c3-rp", req.RedirectURI)
		if err != nil {
			t.Fatal(err)
		}
		return device{sessionID: sess.ID, sessionHandle: sess.Handle, accessToken: tokens.AccessToken, refresh: tokens.RefreshToken}
	}
	tokenValid := func(access string) bool {
		_, err := keys.VerifyAccessToken(ctx, access, oidc.UserinfoAudience)
		return err == nil
	}
	postLogout := func(path, sessionID string) int {
		t.Helper()
		form := url.Values{}
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Tenant-ID", tid)
		req.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: sessionID})
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w.Code
	}
	generation := func() int64 {
		t.Helper()
		var user domain.User
		if err := gdb.Select("credential_version").First(&user, "id = ?", uid).Error; err != nil {
			t.Fatal(err)
		}
		return user.CredentialVersion
	}

	// C16/C17/C22：默认退出只影响来源会话及其派生凭据，另一设备保留。
	computer := newDevice("computer", 1)
	phone := newDevice("phone", 1)
	if !tokenValid(computer.accessToken) || !tokenValid(phone.accessToken) {
		t.Fatal("fixture tokens must be valid before logout")
	}
	if status := postLogout("/api/v1/sso/logout", computer.sessionID); status != http.StatusOK {
		t.Fatalf("default logout status = %d", status)
	}
	if tokenValid(computer.accessToken) {
		t.Fatal("default logout must invalidate current session access token")
	}
	if !tokenValid(phone.accessToken) {
		t.Fatal("default logout must not affect independent session")
	}
	if _, err := flow.Refresh(authCtx, computer.refresh); err == nil {
		t.Fatal("default logout must invalidate linked refresh token")
	}
	if _, err := flow.Refresh(authCtx, phone.refresh); err != nil {
		t.Fatalf("independent refresh must remain usable: %v", err)
	}
	if generation() != 1 {
		t.Fatal("session logout must not bump account generation")
	}

	// C18/C06：显式退出所有设备递增权威代际，旧代际派生凭据全部失效。
	if status := postLogout("/api/v1/sso/logout-all", phone.sessionID); status != http.StatusOK {
		t.Fatalf("logout-all status = %d", status)
	}
	if generation() != 2 {
		t.Fatalf("logout-all must bump generation once, got %d", generation())
	}
	if tokenValid(phone.accessToken) {
		t.Fatal("old generation access token must be rejected")
	}

	// C08：全局下线前签发的 code 不能以正确 PKCE 兑换。
	pendingVerifier, err := oidc.GenerateCodeVerifier()
	if err != nil {
		t.Fatal(err)
	}
	oldReq := oidc.AuthRequest{
		ClientID: "c3-rp", RedirectURI: "https://rp.example.com/cb", ResponseType: "code",
		Scope: "openid profile", Resource: oidc.UserinfoAudience, State: "pending",
		TenantID: tid, SessionID: phone.sessionHandle, CredentialVersion: 1,
		CodeChallenge: oidc.CodeChallenge(pendingVerifier), CodeChallengeMethod: "S256",
	}
	callback, err := flow.Authorize(domain.WithCredentialVersion(ctx, 1), oldReq, uid)
	if err == nil {
		parsed, _ := url.Parse(callback)
		if _, err = flow.Exchange(authCtx, parsed.Query().Get("code"), pendingVerifier, "c3-rp", oldReq.RedirectURI); err == nil {
			t.Fatal("code signed before global logout must not be exchanged")
		}
	}

	// C24/C28：同次刷新 30 秒内回取同一组凭据；回取前退出会话则拒绝。
	fresh := newDevice("fresh", generation())
	tokenForm := func(refresh, requestID string) url.Values {
		form := url.Values{"grant_type": {"refresh_token"}, "client_id": {"c3-rp"}, "refresh_token": {refresh}}
		if requestID != "" {
			form.Set("request_id", requestID)
		}
		return form
	}
	tokenRequest := func(form url.Values) (int, map[string]any) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/t/"+tid+"/oauth2/token",
			strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		var body map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return w.Code, body
	}
	status, first := tokenRequest(tokenForm(fresh.refresh, "req-c3-1"))
	if status != http.StatusOK {
		t.Fatalf("first refresh status = %d body=%v", status, first)
	}
	status, recovered := tokenRequest(tokenForm(fresh.refresh, "req-c3-1"))
	if status != http.StatusOK || recovered["access_token"] != first["access_token"] ||
		recovered["refresh_token"] != first["refresh_token"] {
		t.Fatalf("same-request recovery failed: status=%d first=%v recovered=%v", status, first, recovered)
	}
	if status := postLogout("/api/v1/sso/logout", fresh.sessionID); status != http.StatusOK {
		t.Fatalf("logout before recovery status = %d", status)
	}
	status, _ = tokenRequest(tokenForm(fresh.refresh, "req-c3-1"))
	if status == http.StatusOK {
		t.Fatal("cached refresh result must not bypass session logout")
	}

	// C19：一条 family 的 refresh 重放只终止该链，其他 family 保留。
	left := newDevice("left", generation())
	right := newDevice("right", generation())
	rotated, err := flow.Refresh(authCtx, left.refresh)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := flow.Refresh(authCtx, left.refresh); err == nil {
		t.Fatal("refresh replay must be rejected")
	}
	if _, err := flow.Refresh(authCtx, right.refresh); err != nil {
		t.Fatalf("other family must survive replay: %v", err)
	}

	// C20：单 Token 撤销不因同时知道 UserID 扩大为账号范围。
	single := newDevice("single", generation())
	claims, err := keys.VerifyAccessToken(ctx, single.accessToken, oidc.UserinfoAudience)
	if err != nil {
		t.Fatal(err)
	}
	if err := credRevocation.Revoke(ctx, platformcred.Scope{
		TenantID: tid, UserID: uid, JTI: claims.JTI,
		Target: platformcred.TargetToken, Reason: platformcred.ReasonLogout,
	}); err != nil {
		t.Fatal(err)
	}
	if tokenValid(single.accessToken) {
		t.Fatal("explicitly revoked token must be rejected")
	}
	other := newDevice("after-single", generation())
	if !tokenValid(other.accessToken) {
		t.Fatal("single token revocation must not escalate to account scope")
	}
	_ = rotated
}

func setC3Policy(t *testing.T, gdb *gorm.DB, tid, policy string, version int64) {
	t.Helper()
	if err := gdb.Model(&domain.Tenant{}).Where("id = ?", tid).Updates(map[string]any{
		"auth_policy": policy, "policy_version": version, "status": domain.AccountActive,
	}).Error; err != nil {
		t.Fatal(err)
	}
}

func cleanRedisKeys(t *testing.T, rdb *redis.Client, tid, uid string) {
	t.Helper()
	patterns := []string{
		"iam:sso:" + tid + ":*", "iam:sso-user:" + tid + ":" + uid,
		"iam:oidc:refresh:*", "iam:oidc:refresh-result:*", "iam:oidc:refresh-inflight:*",
		"iam:token-revoked:*", "iam:oidc:code:*",
	}
	ctx := context.Background()
	for _, pattern := range patterns {
		keys, err := rdb.Keys(ctx, pattern).Result()
		if err != nil {
			t.Fatal(err)
		}
		if len(keys) > 0 {
			if err := rdb.Del(ctx, keys...).Err(); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Cleanup(func() {
		for _, pattern := range patterns {
			keys, _ := rdb.Keys(ctx, pattern).Result()
			if len(keys) > 0 {
				_ = rdb.Del(ctx, keys...).Err()
			}
		}
	})
}

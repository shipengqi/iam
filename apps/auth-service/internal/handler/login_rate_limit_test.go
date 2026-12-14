package handler_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis"
	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion/completiontest"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/federation"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/apps/auth-service/internal/webauthn"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
)

// newRedisLimiter 构造跑真实计数语义的限流器：miniredis 执行同一段 Lua，
// 固定窗口、首次 PEXPIRE 与 key 布局都由生产实现决定，测试不镜像规则。
func newRedisLimiter(t *testing.T, policies map[string]ratelimit.Policy) *ratelimit.Limiter {
	t.Helper()
	srv, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	rdb := redis.NewClient(&redis.Options{Addr: srv.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	return ratelimit.New(rdb, policies)
}

func assertErrorCode(t *testing.T, w *httptest.ResponseRecorder, want string) {
	t.Helper()
	var env response.ErrorEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v (body=%s)", err, w.Body.String())
	}
	if env.Error.Code != want {
		t.Fatalf("error.code = %q, want %q; body=%s", env.Error.Code, want, w.Body.String())
	}
}

// TestMFAVerifyRouteIsRateLimited 守护 AUTH-21 的路由级闸门：
// /api/v1/auth/mfa/verify 与本地登录共用同一条 login 策略，超窗口必须 429。
// 修复前该路由没有中间件，6 位动态码可被无限次尝试。
func TestMFAVerifyRouteIsRateLimited(t *testing.T) {
	limiter := newRedisLimiter(t, map[string]ratelimit.Policy{
		"login": {Limit: 2, Window: time.Minute},
	})
	router := testsupport.AuthRouter(nil, limiter)

	for i := 0; i < 2; i++ {
		w := doJSON(t, router, "POST", "/api/v1/auth/mfa/verify", `{"code":"123456"}`, "t_1")
		if w.Code == http.StatusTooManyRequests {
			t.Fatalf("request %d was limited too early: %s", i+1, w.Body.String())
		}
	}
	w := doJSON(t, router, "POST", "/api/v1/auth/mfa/verify", `{"code":"123456"}`, "t_1")
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("third verify should be 429, got %d: %s", w.Code, w.Body.String())
	}
	assertErrorCode(t, w, response.CodeTooManyRequests)
}

// stepUp 用给定租户的会话提交一次补充认证动态码。
func stepUp(t *testing.T, h http.Handler, tenant, cookieID, code string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/v1/auth/mfa/verify",
		strings.NewReader(fmt.Sprintf(`{"code":%q}`, code)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tenant-ID", tenant)
	if cookieID != "" {
		req.AddCookie(&http.Cookie{Name: "iam_sso", Value: cookieID})
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// TestMFAStepUpBudgetIsPerUser 守护 AUTH-21 的第二道闸：step-up 动态码的
// 尝试额度按 tenantID:userID 计数，跨会话共享；额度耗尽后连正确码也先被 429
// 拒绝（验证不再发生，不留猜码 oracle）。同一 IP 下的另一个用户不受影响 ——
// 证明额度不是按 IP 或全局计数。
func TestMFAStepUpBudgetIsPerUser(t *testing.T) {
	limiter := newRedisLimiter(t, map[string]ratelimit.Policy{
		"login":                  {Limit: 100, Window: time.Minute},
		ratelimit.ScopeMFAStepUp: {Limit: 2, Window: 15 * time.Minute},
	})

	users := newMemStore()
	u1 := addUser(users, "13800000001", "Str0ng!Pass")
	// 同一租户的第二个用户：与 u1 共用 IP 与策略，但有自己的尝试额度。
	users.add(&domain.User{ID: "u2", TenantID: "t_1", Username: "bob", Status: domain.AccountActive, CredentialVersion: 1})
	adm := tenantadmission.NewStubAdmission()
	uc := testsupport.AuthUsecase(users, users, captcha.NewMemoryStore(),
		lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention), adm)
	manager := mfa.NewManager("IAM", mfa.NewMemorySecretStore())
	// u1 绑定并确认 TOTP：额度耗尽后必须拒绝「本来正确的」动态码。
	enrollment, err := manager.Enroll(context.Background(), "t_1", u1.ID, u1.ID)
	if err != nil {
		t.Fatal(err)
	}
	confirmCode, err := totp.GenerateCode(enrollment.Secret, time.Now().Add(-30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Confirm(context.Background(), "t_1", u1.ID, confirmCode); err != nil {
		t.Fatal(err)
	}

	sessions := sso.NewMemoryStore()
	router := testsupport.AuthRouter(uc, limiter, testsupport.AuthRouterOptions{
		MFA: manager, MFASubject: handler.NewMFASubject(sessions),
		Challenges: mfachallenge.NewMemoryStore(), SessionIss: sessionissue.NewStub(sessions),
	})

	createSession := func(userID string) *sso.Session {
		t.Helper()
		sess, err := sessions.Create(domain.WithCredentialVersion(
			authn.WithContext(context.Background(),
				authn.NewContext("t_1", userID, 1, time.Now().UTC(), authn.MethodPassword)), 1),
			"t_1", userID, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return sess
	}
	sess := createSession(u1.ID)
	otherUser := createSession("u2")

	for i := 0; i < 2; i++ {
		w := stepUp(t, router, "t_1", sess.ID, "999999")
		if w.Code != http.StatusBadRequest {
			t.Fatalf("attempt %d status=%d body=%s", i+1, w.Code, w.Body.String())
		}
	}
	w := stepUp(t, router, "t_1", sess.ID, "999999")
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("exhausted budget status=%d body=%s", w.Code, w.Body.String())
	}
	assertErrorCode(t, w, response.CodeTooManyRequests)

	// 额度已耗尽：下一个时间步的正确动态码也必须先被限流拒绝，
	// 说明扣减发生在验证之前，而不是「失败后计数」。
	validCode, err := totp.GenerateCode(enrollment.Secret, time.Now().Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	w = stepUp(t, router, "t_1", sess.ID, validCode)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("valid code after exhaustion status=%d body=%s", w.Code, w.Body.String())
	}

	// 另一个用户有自己的额度：未被 429，走到「未绑定因子」的 400。
	other := stepUp(t, router, "t_1", otherUser.ID, "999999")
	if other.Code != http.StatusBadRequest {
		t.Fatalf("other user status=%d body=%s", other.Code, other.Body.String())
	}
	assertErrorCode(t, other, response.CodeMFANotEnrolled)
}

// TestFederationPasswordLoginIsRateLimited 守护 LDAP 密码登录入口：
// 该端点直接校验外部目录凭据，必须与本地登录同一条 login 策略。
func TestFederationPasswordLoginIsRateLimited(t *testing.T) {
	limiter := newRedisLimiter(t, map[string]ratelimit.Policy{
		"login": {Limit: 2, Window: time.Minute},
	})
	service := federation.NewService(
		&fakeFederationProviders{providers: map[string]*domain.IdentityProvider{}},
		federation.NewMemoryStateStore(), fakeFederationResolver{},
		sessionissue.NewStub(sso.NewMemoryStore()), "http://localhost", nil,
		completiontest.ForUser(&domain.User{ID: "u_federated", Status: "active", CredentialVersion: 1},
			tenantadmission.NewStubAdmission()),
	)
	router := handler.NewFederationRouter(handler.FederationRouterDeps{
		Surface: httpsurface.New(httpsurface.Deps{Admission: tenantadmission.NewStubAdmission()}),
		Service: service, Limiter: limiter,
	})

	post := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/federation/ldap/login",
			strings.NewReader(`{"username":"alice","password":"secret"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Tenant-ID", "t_1")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	for i := 0; i < 2; i++ {
		if w := post(); w.Code == http.StatusTooManyRequests {
			t.Fatalf("request %d was limited too early: %s", i+1, w.Body.String())
		}
	}
	w := post()
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("third password login should be 429, got %d: %s", w.Code, w.Body.String())
	}
	assertErrorCode(t, w, response.CodeTooManyRequests)
}

// newWebAuthnRouterWithLimiter 用生产同构依赖装配 Passkey 模块，只替换限流器。
func newWebAuthnRouterWithLimiter(t *testing.T, limiter *ratelimit.Limiter,
	users webauthn.UserStore) *handler.WebAuthnRouter {
	t.Helper()
	manager, err := webauthn.NewManager(
		webauthn.Config{RPID: "localhost", RPDisplayName: "IAM", RPOrigins: []string{"http://localhost:5173"}},
		users, &webauthn.MemoryCredentialStore{}, webauthn.NewMemorySessionStore(),
	)
	if err != nil {
		t.Fatal(err)
	}
	sessions := sso.NewMemoryStore()
	return handler.NewWebAuthnRouter(handler.WebAuthnRouterDeps{
		Surface: httpsurface.New(httpsurface.Deps{}), Manager: manager, Sessions: sessions,
		SessionIss: sessionissue.NewStub(sessions),
		Keys:       oidc.NewKeyManager("iss", oidc.NewTestGate(nil, nil, nil, "")),
		Completion: testsupport.AuthUsecase(newMemStore(), newMemStore(), captcha.NewMemoryStore(),
			lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention),
			tenantadmission.NewStubAdmission()).Completion(),
		Limiter: limiter,
	})
}

func postWebAuthnLogin(t *testing.T, h http.Handler, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tenant-ID", "t1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// TestWebAuthnLoginIsRateLimited 守护 Passkey 断言入口：begin 与 finish 都在
// login 窗口内计数，修复前两个端点都没有任何限流。
func TestWebAuthnLoginIsRateLimited(t *testing.T) {
	limiter := newRedisLimiter(t, map[string]ratelimit.Policy{
		"login": {Limit: 2, Window: time.Minute},
	})
	router := newWebAuthnRouterWithLimiter(t, limiter, fakeWebAuthnUsers{})

	for i := 0; i < 2; i++ {
		w := postWebAuthnLogin(t, router, "/api/v1/webauthn/login/begin", `{"identifier":"nobody"}`)
		if w.Code == http.StatusTooManyRequests {
			t.Fatalf("request %d was limited too early: %s", i+1, w.Body.String())
		}
	}
	w := postWebAuthnLogin(t, router, "/api/v1/webauthn/login/begin", `{"identifier":"nobody"}`)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("third begin should be 429, got %d: %s", w.Code, w.Body.String())
	}
	assertErrorCode(t, w, response.CodeTooManyRequests)

	// finish 与 begin 共用同一窗口：预算耗尽后断言提交同样被拒绝。
	finish := postWebAuthnLogin(t, router, "/api/v1/webauthn/login/finish",
		`{"session_id":"s","credential":{"id":"x"}}`)
	if finish.Code != http.StatusTooManyRequests {
		t.Fatalf("finish after exhausted window status=%d body=%s", finish.Code, finish.Body.String())
	}
}

// suspendedWebAuthnUsers 让 bob 存在但不可认证，用于比较「账号存在但停用」
// 与「账号不存在」两个分支的对外响应。
type suspendedWebAuthnUsers struct{ fakeWebAuthnUsers }

func (suspendedWebAuthnUsers) GetByID(ctx context.Context, tenantID, id string) (*domain.User, error) {
	if tenantID == "t1" && id == "u_bob" {
		return &domain.User{ID: "u_bob", TenantID: "t1", Username: "bob", Status: domain.AccountSuspended, CredentialVersion: 1}, nil
	}
	return fakeWebAuthnUsers{}.GetByID(ctx, tenantID, id)
}

func (suspendedWebAuthnUsers) FindByIdentifier(ctx context.Context, tenantID, identifier string) (*domain.User, error) {
	if tenantID == "t1" && identifier == "bob" {
		return suspendedWebAuthnUsers{}.GetByID(ctx, tenantID, "u_bob")
	}
	return fakeWebAuthnUsers{}.FindByIdentifier(ctx, tenantID, identifier)
}

// TestWebAuthnBeginLoginHidesUserExistence 守护 AUTH-21 的枚举分支：
// 未知账号与已停用账号的 begin 响应必须完全一致（状态码 + code + 文案），
// 否则这个公开端点就是账号存在性探针。
func TestWebAuthnBeginLoginHidesUserExistence(t *testing.T) {
	router := newWebAuthnRouterWithLimiter(t, ratelimit.NewNoop(), suspendedWebAuthnUsers{})

	envelope := func(identifier string) (int, response.ErrorDetail) {
		t.Helper()
		w := postWebAuthnLogin(t, router, "/api/v1/webauthn/login/begin",
			fmt.Sprintf(`{"identifier":%q}`, identifier))
		var env response.ErrorEnvelope
		if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
			t.Fatalf("decode envelope: %v (body=%s)", err, w.Body.String())
		}
		return w.Code, env.Error
	}

	unknownStatus, unknown := envelope("nobody")
	suspendedStatus, suspended := envelope("bob")

	if unknownStatus != http.StatusNotFound || suspendedStatus != http.StatusNotFound {
		t.Fatalf("status: unknown=%d suspended=%d, want both 404", unknownStatus, suspendedStatus)
	}
	if unknown.Code != suspended.Code || unknown.Message != suspended.Message {
		t.Fatalf("enumerable response: unknown=%+v suspended=%+v", unknown, suspended)
	}
	if unknown.Code != response.CodeNotFound {
		t.Fatalf("code = %q, want %q", unknown.Code, response.CodeNotFound)
	}
}

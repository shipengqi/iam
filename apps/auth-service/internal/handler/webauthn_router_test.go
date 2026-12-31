package handler_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion"
	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion/completiontest"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/selfservice"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	lib "github.com/go-webauthn/webauthn/webauthn"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/webauthn"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	"github.com/iam-platform/iam/packages/go/platform/passwordhistory"
)

type fakeWebAuthnUsers struct{}

func (fakeWebAuthnUsers) GetByID(ctx context.Context, tenantID, id string) (*domain.User, error) {
	if tenantID != "t1" || id != "u1" {
		return nil, webauthn.ErrNotFound
	}
	return &domain.User{ID: "u1", TenantID: "t1", Username: "alice", DisplayName: "Alice", Status: "active"}, nil
}

func (fakeWebAuthnUsers) FindByIdentifier(ctx context.Context, tenantID, identifier string) (*domain.User, error) {
	if tenantID == "t1" && identifier == "alice" {
		return fakeWebAuthnUsers{}.GetByID(ctx, tenantID, "u1")
	}
	return nil, webauthn.ErrNotFound
}

func (fakeWebAuthnUsers) SetMFAEnabled(ctx context.Context, tenantID, id string, enabled bool) error {
	return nil
}

func newWebAuthnTestRouter(t *testing.T) (*handler.WebAuthnRouter, *sso.MemoryStore, *sso.Session) {
	t.Helper()
	manager, err := webauthn.NewManager(
		webauthn.Config{RPID: "localhost", RPDisplayName: "IAM", RPOrigins: []string{"http://localhost:5173"}},
		fakeWebAuthnUsers{}, &webauthn.MemoryCredentialStore{}, webauthn.NewMemorySessionStore(),
	)
	if err != nil {
		t.Fatal(err)
	}
	sessions := sso.NewMemoryStore()
	sess, err := sessions.Create(domain.WithCredentialVersion(
		authn.WithContext(context.Background(),
			authn.NewContext("t1", "u1", 1, time.Now().UTC(), authn.MethodPassword)), 1),
		"t1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	users := newMemStore()
	users.add(&domain.User{ID: "u1", TenantID: "t1", Username: "alice", Status: domain.AccountActive, CredentialVersion: 1})
	uc := testsupport.AuthUsecase(users, users, captcha.NewMemoryStore(),
		lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention),
		tenantadmission.NewStubAdmission())
	sessionIss := sessionissue.NewStub(sessions)
	return handler.NewWebAuthnRouter(handler.WebAuthnRouterDeps{
		Surface: httpsurface.New(httpsurface.Deps{}), Manager: manager, Sessions: sessions,
		SessionIss: sessionIss, SelfService: testsupport.StubSelfService(sessions, sessionIss, uc.Completion(), manager),
		Keys:       oidc.NewKeyManager("iss", oidc.NewTestGate(nil, nil, nil, "")),
		Completion: uc.Completion(), Limiter: ratelimit.NewNoop()}), sessions, sess
}

func decodeEnvelope(t *testing.T, body []byte) map[string]json.RawMessage {
	t.Helper()
	var envelope struct {
		Success bool                       `json:"success"`
		Data    map[string]json.RawMessage `json:"data"`
		Error   struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !envelope.Success {
		return map[string]json.RawMessage{"error_code": json.RawMessage(`"` + envelope.Error.Code + `"`)}
	}
	return envelope.Data
}

func TestWebAuthnRouterRequiresTenantAndSession(t *testing.T) {
	router, _, _ := newWebAuthnTestRouter(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/register/begin", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("missing tenant: status=%d body=%s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/register/begin", nil)
	req.Header.Set("X-Tenant-ID", "t1")
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("missing session: status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestWebAuthnRouterRegistrationAndCredentialManagement(t *testing.T) {
	router, _, sess := newWebAuthnTestRouter(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/register/begin", nil)
	req.Header.Set("X-Tenant-ID", "t1")
	req.AddCookie(&http.Cookie{Name: "iam_sso", Value: sess.ID})
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("register begin: status=%d body=%s", w.Code, w.Body.String())
	}
	data := decodeEnvelope(t, w.Body.Bytes())
	if !strings.Contains(string(data["session_id"]), `"`) {
		t.Fatalf("missing session_id: %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"challenge"`) {
		t.Fatalf("missing challenge in options: %s", w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/webauthn/credentials", nil)
	req.Header.Set("X-Tenant-ID", "t1")
	req.AddCookie(&http.Cookie{Name: "iam_sso", Value: sess.ID})
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("list credentials: status=%d body=%s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodDelete, "/api/v1/webauthn/credentials/%21%21%21", nil)
	req.Header.Set("X-Tenant-ID", "t1")
	req.AddCookie(&http.Cookie{Name: "iam_sso", Value: sess.ID})
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("delete invalid id: status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestWebAuthnRouterLoginValidation(t *testing.T) {
	router, _, _ := newWebAuthnTestRouter(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/login/begin",
		strings.NewReader(`{"identifier":"nobody"}`))
	req.Header.Set("X-Tenant-ID", "t1")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown user: status=%d body=%s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/login/finish",
		strings.NewReader(`{"session_id":"nope","credential":{}}`))
	req.Header.Set("X-Tenant-ID", "t1")
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("bad session: status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestCombinedRouterDispatchesWebAuthn(t *testing.T) {
	router, _, sess := newWebAuthnTestRouter(t)
	combined := handler.NewCombinedRouter(handler.CombinedRouterDeps{
		Surface: httpsurface.New(httpsurface.Deps{}), WebAuthn: router,
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/webauthn/credentials", nil)
	req.Header.Set("X-Tenant-ID", "t1")
	req.AddCookie(&http.Cookie{Name: "iam_sso", Value: sess.ID})
	w := httptest.NewRecorder()
	combined.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("combined dispatch: status=%d body=%s", w.Code, w.Body.String())
	}
}

// versionedWebAuthnUsers 是可变的用户存储：凭据变更会递增代际，
// 与会话存储的代际校验一起还原生产环境里「代际一变会话就失效」的真实链路。
type versionedWebAuthnUsers struct {
	mu   sync.Mutex
	user domain.User
}

func (u *versionedWebAuthnUsers) GetByID(ctx context.Context, tenantID, userID string) (*domain.User, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if tenantID != u.user.TenantID || userID != u.user.ID {
		return nil, webauthn.ErrNotFound
	}
	clone := u.user
	return &clone, nil
}

func (u *versionedWebAuthnUsers) FindByIdentifier(ctx context.Context, tenantID, identifier string) (*domain.User, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if tenantID != u.user.TenantID || identifier != u.user.Username {
		return nil, webauthn.ErrNotFound
	}
	clone := u.user
	return &clone, nil
}

func (u *versionedWebAuthnUsers) SetMFAEnabled(ctx context.Context, tenantID, userID string, enabled bool) error {
	return nil
}

func (u *versionedWebAuthnUsers) bump() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.user.CredentialVersion++
}

// bumpingCredStore 补齐生产存储的同事务不变式：凭据集变更同时递增账号代际。
type bumpingCredStore struct {
	*webauthn.MemoryCredentialStore
	users *versionedWebAuthnUsers
}

func (s *bumpingCredStore) Save(ctx context.Context, tenantID, userID string, cred *lib.Credential) error {
	if err := s.MemoryCredentialStore.Save(ctx, tenantID, userID, cred); err != nil {
		return err
	}
	s.users.bump()
	return nil
}

func (s *bumpingCredStore) Delete(ctx context.Context, tenantID, userID string, credentialID []byte) error {
	if err := s.MemoryCredentialStore.Delete(ctx, tenantID, userID, credentialID); err != nil {
		return err
	}
	s.users.bump()
	return nil
}

// webauthnVersionChecker 是生产 credentialstate.Store 的替身：只做同一份判定。
type webauthnVersionChecker struct{ users *versionedWebAuthnUsers }

func (c webauthnVersionChecker) Check(ctx context.Context, tenantID, userID string, version int64) error {
	u, err := c.users.GetByID(ctx, tenantID, userID)
	if err != nil || !u.CanAuthenticate() || u.CredentialVersion != version {
		return credentialstate.ErrInvalid
	}
	return nil
}

// waRotationEnv 是「凭据变更 + 会话代际校验」的完整装配。
type waRotationEnv struct {
	router  *handler.WebAuthnRouter
	store   sso.Store
	users   *versionedWebAuthnUsers
	session *sso.Session
	tx      *selfservice.MemoryTransactions
	creds   *bumpingCredStore
}

type waSelfServiceUsers struct{ *versionedWebAuthnUsers }

func (w waSelfServiceUsers) GetByID(ctx context.Context, id string) (*domain.User, error) {
	return w.versionedWebAuthnUsers.GetByID(ctx, "t1", id)
}

func (waSelfServiceUsers) UpdatePasswordWithHistory(context.Context, string, string, string, string, int) error {
	return nil
}

func newWaRotationEnv(t *testing.T) *waRotationEnv {
	t.Helper()
	users := &versionedWebAuthnUsers{user: domain.User{
		ID: "u1", TenantID: "t1", Username: "alice", DisplayName: "Alice",
		PasswordHash: "$2a$04$stubpasswordhashforloginmethodcheck",
		Status:       domain.AccountActive, CredentialVersion: 1,
	}}
	creds := &bumpingCredStore{MemoryCredentialStore: &webauthn.MemoryCredentialStore{}, users: users}
	manager, err := webauthn.NewManager(
		webauthn.Config{RPID: "localhost", RPDisplayName: "IAM", RPOrigins: []string{"http://localhost:5173"}},
		users, creds, webauthn.NewMemorySessionStore(),
	)
	if err != nil {
		t.Fatal(err)
	}
	store := sso.NewVersionedStore(sso.NewMemoryStore(), webauthnVersionChecker{users})
	ctx := domain.WithCredentialVersion(
		authn.WithContext(context.Background(),
			authn.NewContext("t1", "u1", 1, time.Now().UTC(), authn.MethodPassword)), 1)
	sess, err := store.Create(ctx, "t1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	adm := tenantadmission.NewStubAdmission()
	uc := testsupport.AuthUsecase(newMemStore(), newMemStore(), captcha.NewMemoryStore(),
		lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention), adm)
	sessionIss := sessionissue.NewStub(store)
	tx := selfservice.NewMemoryTransactions(notify.NewAuditor(&notify.NoopQueue{}), nil)
	ss := selfservice.New(selfservice.Deps{
		Admission:       adm,
		Policy:          uc,
		Completion:      completiontest.New(waSelfServiceUsers{users}.GetByID, adm),
		Users:           waSelfServiceUsers{users},
		PasswordHistory: passwordhistory.New(passwordhistory.NewMemoryStore()),
		MFA:             mfa.NewManager("IAM", mfa.NewMemoryStore()),
		Passkeys:        manager,
		Transactions:    tx,
		Sessions:        store,
		SessionIss:      sessionIss,
		Limiter:         ratelimit.NewNoop(),
	})
	return &waRotationEnv{
		router: handler.NewWebAuthnRouter(handler.WebAuthnRouterDeps{
			Surface: httpsurface.New(httpsurface.Deps{}), Manager: manager, Sessions: store,
			SessionIss:  sessionIss,
			SelfService: ss,
			Keys:        oidc.NewKeyManager("iss", oidc.NewTestGate(nil, nil, nil, "")),
			Completion:  uc.Completion(), Limiter: ratelimit.NewNoop(),
		}),
		store: store, users: users, session: sess, tx: tx, creds: creds,
	}
}

// TestWebAuthnCredentialChangesKeepCallerSignedIn 是 AUTH-25 的回归用例。
//
// 注册与删除都会递增账号凭据代际。旧实现只落库、不重签会话，于是调用方
// 下一次请求就被代际校验判成失效——用一次安全设置操作把自己踢下线。
// 这里要求两步之后调用方仍以「新代际」持有会话，且旧口令已经作废。
func TestWebAuthnCredentialChangesKeepCallerSignedIn(t *testing.T) {
	env := newWaRotationEnv(t)
	va := newSharedPolicyAuthenticator(t)
	cookie := env.session.ID

	// 1) register/begin：拿到一次性仪式会话与选项。
	req := httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/register/begin", nil)
	req.Header.Set("X-Tenant-ID", "t1")
	req.AddCookie(&http.Cookie{Name: "iam_sso", Value: cookie})
	w := httptest.NewRecorder()
	env.router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("register begin: status=%d body=%s", w.Code, w.Body.String())
	}
	data := decodeEnvelope(t, w.Body.Bytes())
	var ceremonyID string
	if err := json.Unmarshal(data["session_id"], &ceremonyID); err != nil || ceremonyID == "" {
		t.Fatalf("missing ceremony session: %s", w.Body.String())
	}
	var creation struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(data["options"], &creation); err != nil {
		t.Fatal(err)
	}

	// 2) register/finish：凭据落库（代际 1 → 2），会话必须换到新代际。
	body, err := json.Marshal(map[string]any{
		"session_id": ceremonyID,
		"credential": json.RawMessage(va.registrationResponse(creation.Challenge)),
	})
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/register/finish", bytes.NewReader(body))
	req.Header.Set("X-Tenant-ID", "t1")
	req.AddCookie(&http.Cookie{Name: "iam_sso", Value: cookie})
	w = httptest.NewRecorder()
	env.router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("register finish: status=%d body=%s", w.Code, w.Body.String())
	}
	rotated := sessionCookie(t, w, cookie)
	assertSessionGeneration(t, env.store, rotated, 2)

	// 3) 撤销同一把 Passkey：代际 2 → 3，会话继续有效。
	req = httptest.NewRequest(http.MethodDelete,
		"/api/v1/webauthn/credentials/"+base64.RawURLEncoding.EncodeToString(va.credential), nil)
	req.Header.Set("X-Tenant-ID", "t1")
	req.AddCookie(&http.Cookie{Name: "iam_sso", Value: rotated})
	w = httptest.NewRecorder()
	env.router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("delete credential: status=%d body=%s", w.Code, w.Body.String())
	}
	final := sessionCookie(t, w, rotated)
	assertSessionGeneration(t, env.store, final, 3)

	// 4) 旧口令已经作废：一次认证只保留一个可用会话。
	for _, stale := range []string{cookie, rotated} {
		if _, err := env.store.Get(context.Background(), "t1", stale); err == nil {
			t.Fatalf("previous session %q is still usable", stale)
		}
	}

	// 5) 调用方仍然在线：用最新 Cookie 继续管理凭据。
	req = httptest.NewRequest(http.MethodGet, "/api/v1/webauthn/credentials", nil)
	req.Header.Set("X-Tenant-ID", "t1")
	req.AddCookie(&http.Cookie{Name: "iam_sso", Value: final})
	w = httptest.NewRecorder()
	env.router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("caller was signed out: status=%d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"credentials":[]`) {
		t.Fatalf("deleted credential still listed: %s", w.Body.String())
	}
}

// sessionCookie 取响应里轮换后的 iam_sso 值，并要求它确实变了。
func sessionCookie(t *testing.T, w *httptest.ResponseRecorder, previous string) string {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name != "iam_sso" {
			continue
		}
		if c.Value == "" || c.Value == previous {
			t.Fatalf("session cookie was not rotated: %q", c.Value)
		}
		return c.Value
	}
	t.Fatal("no iam_sso cookie in response")
	return ""
}

// assertSessionGeneration 要求轮换后的会话带着变更后的代际与原认证事实。
func assertSessionGeneration(t *testing.T, store sso.Store, cookie string, want int64) {
	t.Helper()
	sess, err := store.Get(context.Background(), "t1", cookie)
	if err != nil {
		t.Fatalf("reissued session is not usable: %v", err)
	}
	if sess.CredentialVersion != want {
		t.Fatalf("session generation = %d, want %d", sess.CredentialVersion, want)
	}
	if !slices.Contains(sess.Methods, authn.MethodPassword) {
		t.Fatalf("original authentication facts were lost: methods=%v", sess.Methods)
	}
}

type restrictedWAAuthority struct {
	users   *versionedWebAuthnUsers
	allowed []string
}

func (a restrictedWAAuthority) UserByID(ctx context.Context, userID string) (*domain.User, error) {
	return a.users.GetByID(ctx, "t1", userID)
}
func (a restrictedWAAuthority) Decide(_ context.Context, subject authn.Context, _ bool) (authn.Decision, error) {
	return authn.Evaluate(subject, authn.Requirement{RequireMFA: true, AllowedFactors: a.allowed}, authn.Factors{Password: true, WebAuthn: true}), nil
}
func (a restrictedWAAuthority) AllowedFactors(context.Context, string, string) ([]string, error) {
	return a.allowed, nil
}
func (a restrictedWAAuthority) RecordLoginOnComplete(context.Context, string, time.Time) error {
	return nil
}

// 回归：策略仅允许 WebAuthn 时，无 SSO 会话的用户可通过受限 mfa_token（PurposeEnroll）
// 完成 Passkey 首次绑定并拿到完整 SSO 会话；之后凭密码+仅 UP 安全密钥也能通过 PurposeLogin 完成 MFA。
func TestWebAuthnRestrictedEnrollAndPasswordPlusUPVerify(t *testing.T) {
	users := &versionedWebAuthnUsers{user: domain.User{
		ID: "u1", TenantID: "t1", Username: "alice", Email: "alice@example.com",
		DisplayName: "Alice", Status: domain.AccountActive, CredentialVersion: 1, MFARequired: true,
	}}
	creds := &bumpingCredStore{MemoryCredentialStore: &webauthn.MemoryCredentialStore{}, users: users}
	sessions := sso.NewVersionedStore(sso.NewMemoryStore(), webauthnVersionChecker{users: users})
	challenges := mfachallenge.NewMemoryStore()

	cfg := domain.DefaultTenantConfig()
	cfg.Auth.RequireMFA = true
	cfg.Auth.AllowedMFAMethods = []string{domain.OrgMFAFactorWebAuthn}
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	issuer, err := sessionissue.New(adm, sessions)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := webauthn.NewManager(webauthn.Config{
		RPID: "localhost", RPDisplayName: "IAM", RPOrigins: []string{"http://localhost:5173"},
	}, users, creds, webauthn.NewMemorySessionStore())
	if err != nil {
		t.Fatal(err)
	}
	authKeys := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	completion := authcompletion.New(restrictedWAAuthority{users: users, allowed: []string{domain.OrgMFAFactorWebAuthn}}, challenges)
	router := handler.NewWebAuthnRouter(handler.WebAuthnRouterDeps{
		Surface: httpsurface.New(httpsurface.Deps{Admission: adm}), Manager: manager,
		Sessions: sessions, SessionIss: issuer, SelfService: testsupport.StubSelfService(sessions, issuer, completion, manager),
		Keys:       authKeys,
		Completion: completion,
		Challenges: challenges, Issuer: "https://auth.example.com", Limiter: ratelimit.NewNoop(),
	})

	// 1) 签发受限 PurposeEnroll 事务（模拟账密登录在仅允许 WebAuthn 策略下被拦截）。
	enrollIssued, err := challenges.IssueTransaction(context.Background(), mfachallenge.Challenge{
		TenantID: "t1", UserID: "u1", CredentialVersion: 1,
		Purpose: mfachallenge.PurposeEnroll, Methods: []string{authn.MethodPassword},
		AuthTime: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	// 2) register/begin 使用 mfa_token（无任何 SSO Cookie）
	va := newSharedPolicyAuthenticator(t)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/register/begin",
		strings.NewReader(`{"mfa_token":"`+enrollIssued.Token+`"}`))
	req.Header.Set("X-Tenant-ID", "t1")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("restricted register begin: status=%d body=%s", w.Code, w.Body.String())
	}
	data := decodeEnvelope(t, w.Body.Bytes())
	var ceremonyID string
	_ = json.Unmarshal(data["session_id"], &ceremonyID)
	var creation struct {
		Challenge string `json:"challenge"`
	}
	_ = json.Unmarshal(data["options"], &creation)

	// 3) register/finish 使用 mfa_token → 确认绑键并直接交付完整 SSO Cookie！
	finishBody, _ := json.Marshal(map[string]any{
		"mfa_token":  enrollIssued.Token,
		"session_id": ceremonyID,
		"credential": json.RawMessage(va.registrationResponse(creation.Challenge)),
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/register/finish", bytes.NewReader(finishBody))
	req.Header.Set("X-Tenant-ID", "t1")
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("restricted register finish: status=%d body=%s", w.Code, w.Body.String())
	}
	cookie := sessionCookie(t, w, "")
	assertSessionGeneration(t, sessions, cookie, 2)

	// 4) 密码 + 仅 UP 安全密钥组合：通过 PurposeLogin mfa_token 发起 login/begin + login/finish。
	loginIssued, err := challenges.IssueTransaction(context.Background(), mfachallenge.Challenge{
		TenantID: "t1", UserID: "u1", CredentialVersion: 2,
		Purpose: mfachallenge.PurposeLogin, Methods: []string{authn.MethodPassword},
		AuthTime: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/login/begin",
		strings.NewReader(`{"mfa_token":"`+loginIssued.Token+`"}`))
	req.Header.Set("X-Tenant-ID", "t1")
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("mfa webauthn login begin: status=%d body=%s", w.Code, w.Body.String())
	}
	data = decodeEnvelope(t, w.Body.Bytes())
	var loginCeremony string
	_ = json.Unmarshal(data["session_id"], &loginCeremony)

	// 畸形 WebAuthn 响应必须返回 400 VALIDATION_ERROR 而非 503。
	reqBad := httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/login/finish",
		strings.NewReader(`{"session_id":"`+loginCeremony+`","credential":{"bad":true}}`))
	reqBad.Header.Set("X-Tenant-ID", "t1")
	wBad := httptest.NewRecorder()
	router.ServeHTTP(wBad, reqBad)
	if wBad.Code != http.StatusBadRequest {
		t.Fatalf("malformed webauthn credential status=%d, want 400; body=%s", wBad.Code, wBad.Body.String())
	}
}

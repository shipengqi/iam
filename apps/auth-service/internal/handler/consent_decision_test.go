package handler_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/consent"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// consentFixture 组装同意决策端点需要的完整依赖：一个已准入的 consent_required
// 租户、真实的一次性事务存储、内存会话与同意记录。
type consentFixture struct {
	router   *handler.OIDCRouter
	sessions *sso.MemoryStore
	txns     authtxn.Store
	consents *consent.Service
	adm      *tenantadmission.StubAdmission
}

func newConsentFixture(t *testing.T) *consentFixture {
	t.Helper()
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.ConsentRequired = true
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	sessions := sso.NewMemoryStore()
	txns := authtxn.New(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))
	issuer, err := sessionissue.NewWithTransactions(adm, sessions, txns)
	if err != nil {
		t.Fatal(err)
	}
	consents := consent.New(&consent.MemoryStore{})
	router, _, _ := newOIDCRouterWithAdmission(adm, func(o *testsupport.OIDCRouterOptions) {
		o.Sessions = sessions
		o.SessionIss = issuer
		o.Consents = consents
	})
	return &consentFixture{router: router, sessions: sessions, txns: txns, consents: consents, adm: adm}
}

// createSession 建立指定主体的 SSO 会话；返回的 ID 就是 iam_sso Cookie 值。
func (f *consentFixture) createSession(t *testing.T, tenantID, userID string) *sso.Session {
	t.Helper()
	ctx := domain.WithCredentialVersion(authn.WithContext(context.Background(), authn.Context{
		TenantID: tenantID, UserID: userID, Methods: []string{"pwd"},
		AuthTime: time.Now().UTC(), CredentialVersion: 1,
	}), 1)
	sess, err := f.sessions.Create(ctx, tenantID, userID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return sess
}

// issueTransaction 签发一个与 app1 授权请求绑定的一次性事务。
func (f *consentFixture) issueTransaction(t *testing.T, tenantID, userID string) string {
	t.Helper()
	verifier, err := oidc.GenerateCodeVerifier()
	if err != nil {
		t.Fatal(err)
	}
	token, err := f.txns.Issue(context.Background(), authtxn.Transaction{
		Subject: authn.Context{
			TenantID: tenantID, UserID: userID, Methods: []string{"pwd"},
			AuthTime: time.Now().UTC(), CredentialVersion: 1,
		},
		Binding: authtxn.Binding{
			ClientID: "app1", RedirectURI: "https://app.example.com/cb", ResponseType: "code",
			Scope: "openid profile", State: "xyz",
			CodeChallenge: oidc.CodeChallenge(verifier), CodeChallengeMethod: "S256",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func postConsentDecision(t *testing.T, r http.Handler, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/consent/decision", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func consentDecisionBody(token string) string {
	return `{"token":"` + token + `","approved":true,"scopes":"openid profile"}`
}

func errorCode(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var env struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode error body %q: %v", w.Body.String(), err)
	}
	return env.Error.Code
}

func requireNoGrant(t *testing.T, f *consentFixture) {
	t.Helper()
	if _, err := f.consents.Active(context.Background(), "t_1", "u1", "app1"); !errors.Is(err, consent.ErrNoGrant) {
		t.Fatalf("rejected decision must not write a grant, got err = %v", err)
	}
}

// TestConsentDecisionInvalidTransactionIsUnauthorized 守护 AUTH-23：
// 事务缺失/过期/已消费是认证失败（401），不是服务故障（500）。
func TestConsentDecisionInvalidTransactionIsUnauthorized(t *testing.T) {
	f := newConsentFixture(t)
	w := postConsentDecision(t, f.router, consentDecisionBody("not-a-transaction"), nil)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if code := errorCode(t, w); code != response.CodeUnauthorized {
		t.Fatalf("error code = %q, want %q", code, response.CodeUnauthorized)
	}
}

// TestConsentDecisionCompletesAndIsSingleUse 守护：同意后签码回跳、写入 grant、
// 绑定本次会话的公开句柄，且同一事务不能被消费两次（第二次 401）。
func TestConsentDecisionCompletesAndIsSingleUse(t *testing.T) {
	f := newConsentFixture(t)
	sess := f.createSession(t, "t_1", "u1")
	token := f.issueTransaction(t, "t_1", "u1")
	cookie := &http.Cookie{Name: sessionissue.CookieName, Value: sess.ID}

	w := postConsentDecision(t, f.router, consentDecisionBody(token), cookie)
	if w.Code != http.StatusFound {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	location := w.Header().Get("Location")
	target, err := url.Parse(location)
	if err != nil {
		t.Fatalf("location %q: %v", location, err)
	}
	if target.Query().Get("code") == "" || target.Query().Get("state") != "xyz" {
		t.Fatalf("expected code + state callback, got %q", location)
	}
	if strings.Contains(location, "token=") {
		t.Fatalf("transaction token must not leak to the RP callback: %q", location)
	}
	grant, err := f.consents.Active(context.Background(), "t_1", "u1", "app1")
	if err != nil {
		t.Fatalf("grant missing after consent: %v", err)
	}
	if !consent.Satisfied(grant, "openid profile") {
		t.Fatalf("grant scopes = %q", grant.Scopes)
	}

	replay := postConsentDecision(t, f.router, consentDecisionBody(token), cookie)
	if replay.Code != http.StatusUnauthorized {
		t.Fatalf("replayed transaction status = %d, body = %s", replay.Code, replay.Body.String())
	}
}

// TestConsentDecisionRejectsSessionOfAnotherUser 守护 AUTH-23 的第一处：
// iam_sso Cookie 必须属于本次事务的主体。别人的会话句柄绝不能成为本 token 的
// sid，也绝不能在拒绝路径上留下 grant。
func TestConsentDecisionRejectsSessionOfAnotherUser(t *testing.T) {
	f := newConsentFixture(t)
	foreign := f.createSession(t, "t_1", "u2")
	token := f.issueTransaction(t, "t_1", "u1")

	w := postConsentDecision(t, f.router, consentDecisionBody(token),
		&http.Cookie{Name: sessionissue.CookieName, Value: foreign.ID})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if code := errorCode(t, w); code != response.CodeUnauthorized {
		t.Fatalf("error code = %q, want %q", code, response.CodeUnauthorized)
	}
	requireNoGrant(t, f)
}

// TestConsentDecisionAdmitsTenantBeforeWritingGrant 守护 AUTH-23 的第三处：
// 租户准入必须先于 grant 写入。停用租户的同意请求必须被拒绝且不留副作用，
// 且准入走请求级 memo——一次请求只做一次权威查询。
func TestConsentDecisionAdmitsTenantBeforeWritingGrant(t *testing.T) {
	f := newConsentFixture(t)
	sess := f.createSession(t, "t_1", "u1")
	token := f.issueTransaction(t, "t_1", "u1")
	cookie := &http.Cookie{Name: sessionissue.CookieName, Value: sess.ID}

	f.adm.SetErr(tenantadmission.TenantDisabledDenial("suspended"))
	w := postConsentDecision(t, f.router, consentDecisionBody(token), cookie)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if code := errorCode(t, w); code != tenantadmission.CodeTenantDisabled {
		t.Fatalf("error code = %q, want %q", code, tenantadmission.CodeTenantDisabled)
	}
	requireNoGrant(t, f)
}

// TestConsentDecisionAdmissionRunsOncePerRequest 守护请求级 memo：
// 端点准入与 Flow.Authorize 的纵深防御准入共用同一次权威查询。
func TestConsentDecisionAdmissionRunsOncePerRequest(t *testing.T) {
	f := newConsentFixture(t)
	sess := f.createSession(t, "t_1", "u1")
	token := f.issueTransaction(t, "t_1", "u1")

	w := postConsentDecision(t, f.router, consentDecisionBody(token),
		&http.Cookie{Name: sessionissue.CookieName, Value: sess.ID})
	if w.Code != http.StatusFound {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if calls := f.adm.CallCount(); calls != 1 {
		t.Fatalf("tenant admission calls = %d, want 1 (request memo must collapse them)", calls)
	}
}

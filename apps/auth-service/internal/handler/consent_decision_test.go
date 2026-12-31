package handler_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

// 回归（OIDC Core §3.1.2.6）：租户开启 consent_required 且用户未同意时，
// prompt=none 必须回跳 error=consent_required，不得跳转交互式 /consent 页面。
func TestAuthorizePromptNoneReturnsConsentRequired(t *testing.T) {
	f := newConsentFixture(t)
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.ConsentRequired = true
	cfg.Auth.SetPARRequired(false)
	f.adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))

	sess := f.createSession(t, "t_1", "u1")
	verifier, _ := oidc.GenerateCodeVerifier()
	q := url.Values{
		"tenant_id": {"t_1"}, "client_id": {"app1"}, "redirect_uri": {"https://app.example.com/cb"},
		"response_type": {"code"}, "scope": {"openid profile"}, "state": {"st-none"},
		"code_challenge": {oidc.CodeChallenge(verifier)}, "code_challenge_method": {"S256"},
		"prompt": {"none"},
	}
	req := httptest.NewRequest(http.MethodGet, "/oauth2/authorize?"+q.Encode(), nil)
	req.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: sess.ID})
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)

	if w.Code != http.StatusFound {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if loc.Host != "app.example.com" || loc.Query().Get("error") != "consent_required" || loc.Query().Get("state") != "st-none" {
		t.Fatalf("prompt=none without consent location = %q, want consent_required callback", w.Header().Get("Location"))
	}
}

// 回归：SSOEnabled=true 时，已有 SSO Cookie 的用户完成重认证并携带一次性 txn 后，
// /oauth2/authorize?prompt=login 必须优先消费 txn 判为 freshAuth 并签发 code。
func TestAuthorizePromptLoginSucceedsWithFreshTxnUnderSSO(t *testing.T) {
	f := newConsentFixture(t)
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.ConsentRequired = false
	cfg.Auth.SSOEnabled = true
	cfg.Auth.SetPARRequired(false)
	f.adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))

	sess := f.createSession(t, "t_1", "u1")
	verifier, _ := oidc.GenerateCodeVerifier()
	challenge := oidc.CodeChallenge(verifier)
	binding := authtxn.Binding{
		ClientID: "app1", RedirectURI: "https://app.example.com/cb", ResponseType: "code",
		Scope: "openid profile", State: "st-login",
		CodeChallenge: challenge, CodeChallengeMethod: "S256",
		Resource: oidc.UserinfoAudience,
	}
	// 1) 仅有旧 SSO Cookie、无 txn 时，prompt=login 拒绝并返回 login_required。
	q := url.Values{
		"tenant_id": {"t_1"}, "client_id": {"app1"}, "redirect_uri": {"https://app.example.com/cb"},
		"response_type": {"code"}, "scope": {"openid profile"}, "state": {"st-login"},
		"code_challenge": {challenge}, "code_challenge_method": {"S256"},
		"prompt": {"login"},
	}
	reqOld := httptest.NewRequest(http.MethodGet, "/oauth2/authorize?"+q.Encode(), nil)
	reqOld.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: sess.ID})
	wOld := httptest.NewRecorder()
	f.router.ServeHTTP(wOld, reqOld)
	if loc := wOld.Header().Get("Location"); !strings.Contains(loc, "error=login_required") {
		t.Fatalf("prompt=login with stale SSO cookie location = %q, want login_required", loc)
	}

	// 2) 重认证时 sessionissue.Complete 同时交付 SSO Cookie 与一次性 txn，再次访问 prompt=login 成功签码。
	txnToken, err := f.txns.Issue(context.Background(), authtxn.Transaction{
		Subject: authn.Context{
			TenantID: "t_1", UserID: "u1", Methods: []string{"pwd"},
			AuthTime: time.Now().UTC(), CredentialVersion: 1,
		},
		Binding: binding,
	})
	if err != nil {
		t.Fatal(err)
	}
	q.Set("txn", txnToken)
	reqFresh := httptest.NewRequest(http.MethodGet, "/oauth2/authorize?"+q.Encode(), nil)
	reqFresh.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: sess.ID})
	wFresh := httptest.NewRecorder()
	f.router.ServeHTTP(wFresh, reqFresh)
	if wFresh.Code != http.StatusFound {
		t.Fatalf("prompt=login with fresh txn status = %d body = %s", wFresh.Code, wFresh.Body.String())
	}
	loc, _ := url.Parse(wFresh.Header().Get("Location"))
	if loc.Query().Get("code") == "" || loc.Query().Get("state") != "st-login" {
		t.Fatalf("prompt=login with fresh txn location = %q, want code callback", wFresh.Header().Get("Location"))
	}
}

func TestConsentChallengeAndJSONDecision(t *testing.T) {
	f := newConsentFixture(t)
	sess := f.createSession(t, "t_1", "u1")
	otherSess := f.createSession(t, "t_1", "u2")
	token := f.issueTransaction(t, "t_1", "u1")

	// 1) Cookie 属于其他用户时拒绝查看挑战，且不消费事务。
	badReq := httptest.NewRequest(http.MethodGet, "/api/v1/consent/challenge?token="+url.QueryEscape(token), nil)
	badReq.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: otherSess.ID})
	badW := httptest.NewRecorder()
	f.router.ServeHTTP(badW, badReq)
	if badW.Code != http.StatusUnauthorized {
		t.Fatalf("mismatched cookie challenge status = %d, want 401", badW.Code)
	}

	// 2) 本人会话查看挑战返回应用与权限列表，且不消费事务（后续 decision 仍可提交）。
	req := httptest.NewRequest(http.MethodGet, "/api/v1/consent/challenge?token="+url.QueryEscape(token), nil)
	req.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: sess.ID})
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("challenge status = %d, body = %s", w.Code, w.Body.String())
	}
	var env struct {
		Data struct {
			Token      string `json:"token"`
			ClientID   string `json:"client_id"`
			ClientName string `json:"client_name"`
			Scopes     []struct {
				Code string `json:"code"`
			} `json:"scopes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if env.Data.Token != token || env.Data.ClientID != "app1" || len(env.Data.Scopes) != 2 {
		t.Fatalf("unexpected challenge payload: %+v", env.Data)
	}

	// 3) Accept: application/json 时 decision 返回 JSON { redirect_url } 而不是 302。
	decReq := httptest.NewRequest(http.MethodPost, "/api/v1/consent/decision",
		strings.NewReader(`{"token":"`+token+`","approved":true,"scopes":"openid profile"}`))
	decReq.Header.Set("Content-Type", "application/json")
	decReq.Header.Set("Accept", "application/json")
	decReq.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: sess.ID})
	decW := httptest.NewRecorder()
	f.router.ServeHTTP(decW, decReq)
	if decW.Code != http.StatusOK {
		t.Fatalf("json decision status = %d, body = %s", decW.Code, decW.Body.String())
	}
	var decEnv struct {
		Data struct {
			RedirectURL string `json:"redirect_url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(decW.Body.Bytes(), &decEnv); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(decEnv.Data.RedirectURL, "https://app.example.com/cb?") || !strings.Contains(decEnv.Data.RedirectURL, "code=") {
		t.Fatalf("unexpected redirect_url: %q", decEnv.Data.RedirectURL)
	}

	// 4) SSO Cookie 可在 /account 列出并按 client_id 撤销授权。
	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/me/grants", nil)
	listReq.Header.Set("X-Tenant-ID", "t_1")
	listReq.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: sess.ID})
	listW := httptest.NewRecorder()
	f.router.ServeHTTP(listW, listReq)
	if listW.Code != http.StatusOK {
		t.Fatalf("listGrants status = %d, body = %s", listW.Code, listW.Body.String())
	}
	var listEnv struct {
		Data struct {
			Grants []struct {
				ClientID string   `json:"client_id"`
				Scopes   []string `json:"scopes"`
			} `json:"grants"`
		} `json:"data"`
	}
	if err := json.Unmarshal(listW.Body.Bytes(), &listEnv); err != nil {
		t.Fatal(err)
	}
	if len(listEnv.Data.Grants) != 1 || listEnv.Data.Grants[0].ClientID != "app1" || len(listEnv.Data.Grants[0].Scopes) != 2 {
		t.Fatalf("unexpected grants: %+v", listEnv.Data.Grants)
	}

	revReq := httptest.NewRequest(http.MethodPost, "/api/v1/me/grants/revoke", strings.NewReader(`{"client_id":"app1"}`))
	revReq.Header.Set("Content-Type", "application/json")
	revReq.Header.Set("X-Tenant-ID", "t_1")
	revReq.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: sess.ID})
	revW := httptest.NewRecorder()
	f.router.ServeHTTP(revW, revReq)
	if revW.Code != http.StatusOK {
		t.Fatalf("revokeGrant status = %d, body = %s", revW.Code, revW.Body.String())
	}
	after, _ := f.consents.List(context.Background(), "t_1", "u1")
	if len(after) != 0 {
		t.Fatalf("expected 0 active grants after revoke, got %d", len(after))
	}
}

// ADR-0008 requires current assurance at consent resumption, before any durable grant.
func TestConsentDecisionRechecksAssuranceBeforeGrant(t *testing.T) {
	for _, jsonResponse := range []bool{false, true} {
		t.Run(fmt.Sprint(jsonResponse), func(t *testing.T) {
			f := newConsentFixture(t)
			token := f.issueTransaction(t, "t_1", "u1")
			cfg := domain.DefaultTenantConfig()
			cfg.Auth.ConsentRequired = true
			cfg.Auth.RequireMFA = true
			f.adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 2))
			path := "/api/v1/consent/decision"
			if jsonResponse {
				path += "?format=json"
			}
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(consentDecisionBody(token)))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			f.router.ServeHTTP(w, req)
			target := w.Header().Get("Location")
			if jsonResponse {
				if w.Code != http.StatusOK {
					t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
				}
				var out struct {
					Data struct {
						RedirectURL string `json:"redirect_url"`
					} `json:"data"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
					t.Fatal(err)
				}
				target = out.Data.RedirectURL
			} else if w.Code != http.StatusFound {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
			callback, err := url.Parse(target)
			if err != nil {
				t.Fatal(err)
			}
			if callback.Query().Get("error") != "login_required" || callback.Query().Get("code") != "" || callback.Query().Get("state") != "xyz" {
				t.Fatalf("obsolete assurance issued authorization: %q", target)
			}
			requireNoGrant(t, f)
		})
	}
}

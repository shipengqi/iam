package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/parstore"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
)

// pushAuthorize 把授权参数投递到 PAR 端点，返回只含 client_id + request_uri
// 的查询参数。PAR 强制是租户默认策略，因此凡是要走 /oauth2/authorize 的测试
// 都必须经过这里——否则测的是生产不会进入的分支。
//
// prefix 是租户路径前缀（"" 或 "/t/t_1"）；secret 非空时按 client_secret_basic
// 认证（confidential client）。
func pushAuthorize(t *testing.T, h http.Handler, prefix string, q url.Values, secret string) url.Values {
	t.Helper()
	w := pushAuthorizeRaw(t, h, prefix, q, secret)
	if w.Code != http.StatusCreated {
		t.Fatalf("PAR status = %d, body = %s", w.Code, w.Body.String())
	}
	var out struct {
		RequestURI string `json:"request_uri"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.RequestURI == "" {
		t.Fatalf("PAR body = %s", w.Body.String())
	}
	return url.Values{"client_id": {q.Get("client_id")}, "request_uri": {out.RequestURI}}
}

// pushAuthorizeRaw 返回 PAR 的原始响应，供断言 PAR 自身失败的用例使用。
func pushAuthorizeRaw(t *testing.T, h http.Handler, prefix string, q url.Values, secret string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, prefix+"/oauth2/par", strings.NewReader(q.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if secret != "" {
		req.SetBasicAuth(url.QueryEscape(q.Get("client_id")), url.QueryEscape(secret))
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// authorizeParams 是一组合法的 authorize 参数（public client + PKCE）。
func authorizeParams() url.Values {
	verifier, _ := oidc.GenerateCodeVerifier()
	return url.Values{
		"tenant_id": {"t_1"}, "client_id": {"app1"},
		"redirect_uri": {"https://app.example.com/cb"}, "response_type": {"code"},
		"scope": {"openid profile"}, "state": {"xyz"},
		"code_challenge": {oidc.CodeChallenge(verifier)}, "code_challenge_method": {"S256"},
	}
}

// pushPAR 把参数投递到 PAR 端点，返回完整响应。
func pushPAR(t *testing.T, h http.Handler, path string, q url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(q.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// parRequestURI 断言 PAR 成功并返回 request_uri。
func parRequestURI(t *testing.T, h http.Handler, path string, q url.Values) string {
	t.Helper()
	w := pushPAR(t, h, path, q)
	if w.Code != http.StatusCreated {
		t.Fatalf("PAR status = %d, body = %s", w.Code, w.Body.String())
	}
	var out struct {
		RequestURI string `json:"request_uri"`
		ExpiresIn  int    `json:"expires_in"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("PAR body: %v", err)
	}
	if !strings.HasPrefix(out.RequestURI, "urn:ietf:params:oauth:request_uri:") {
		t.Fatalf("request_uri = %q", out.RequestURI)
	}
	if out.ExpiresIn != 60 {
		t.Fatalf("expires_in = %d, want 60", out.ExpiresIn)
	}
	return out.RequestURI
}

// TestPARAuthorizeFlow 覆盖 PAR 的核心链路：推送 → 只带 request_uri 的 authorize
// → 换码成功，且 request_uri 不可重放。
func TestPARAuthorizeFlow(t *testing.T) {
	r, sessions := newSSOEnabledRouter()
	sess, err := sessions.Create(domain.WithCredentialVersion(context.Background(), 1), "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	q := authorizeParams()
	requestURI := parRequestURI(t, r, "/oauth2/par", q)

	authorizeWith := func(uri string) *httptest.ResponseRecorder {
		query := url.Values{"client_id": {"app1"}, "request_uri": {uri}}
		req := httptest.NewRequest("GET", "/oauth2/authorize?"+query.Encode(), nil)
		req.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: sess.ID})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}

	w := authorizeWith(requestURI)
	if w.Code != http.StatusFound {
		t.Fatalf("authorize status = %d, body = %s", w.Code, w.Body.String())
	}
	location := w.Header().Get("Location")
	if !strings.Contains(location, "code=") || !strings.Contains(location, "state=xyz") {
		t.Fatalf("location = %q", location)
	}

	// 一次性：第二次使用同一个 request_uri 必须被拒绝。
	w = authorizeWith(requestURI)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("replayed request_uri status = %d, want 400", w.Code)
	}
}

// TestPARRejectsBareAuthorizeByDefault 证明默认策略下裸参数 authorize 被拒绝
// （FAPI 2.0：授权参数必须经 PAR）。
func TestPARRejectsBareAuthorizeByDefault(t *testing.T) {
	r, _, _ := newOIDCRouter()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/oauth2/authorize?"+authorizeParams().Encode(), nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", w.Code)
	}
	if !strings.Contains(w.Body.String(), "request_uri is required") {
		t.Fatalf("body = %s", w.Body.String())
	}
}

// TestBareAuthorizeAllowedWhenTenantDisablesPAR 覆盖租户级开关：显式关闭后
// 裸参数仍可用（受控内部客户端场景），且行为与 PAR 前一致。
func TestBareAuthorizeAllowedWhenTenantDisablesPAR(t *testing.T) {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.SetPARRequired(false)
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	r, _, _ := newOIDCRouterWithAdmission(adm)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/oauth2/authorize?"+authorizeParams().Encode(), nil))
	// 无会话 → login_required 回跳，说明请求已通过参数关卡。
	if w.Code != http.StatusFound || !strings.Contains(w.Header().Get("Location"), "login_required") {
		t.Fatalf("status = %d, location = %q", w.Code, w.Header().Get("Location"))
	}
}

// TestPARValidatesBeforeUserSeesLogin 证明未注册的 scope / 调用方认证
// 在 PAR 阶段就失败，不会等到用户登录之后。
func TestPARValidatesBeforeUserSeesLogin(t *testing.T) {
	r, _, _ := newOIDCRouter()

	q := authorizeParams()
	q.Set("scope", "openid orders:read")
	w := pushPAR(t, r, "/oauth2/par", q)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_scope") {
		t.Fatalf("unregistered scope: status = %d body = %s", w.Code, w.Body.String())
	}

	unknown := authorizeParams()
	unknown.Set("client_id", "evil")
	w = pushPAR(t, r, "/oauth2/par", unknown)
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "invalid_client") {
		t.Fatalf("unknown client: status = %d body = %s", w.Code, w.Body.String())
	}
}

// TestPARRejectsMismatchedClient 证明 request_uri 与 client_id 绑定：
// 换一个 client_id 使用同一个 request_uri 必须失败。
func TestPARRejectsMismatchedClient(t *testing.T) {
	r, sessions := newSSOEnabledRouter()
	sess, _ := sessions.Create(domain.WithCredentialVersion(context.Background(), 1), "t_1", "u1", time.Hour)
	requestURI := parRequestURI(t, r, "/oauth2/par", authorizeParams())

	query := url.Values{"client_id": {"other"}, "request_uri": {requestURI}}
	req := httptest.NewRequest("GET", "/oauth2/authorize?"+query.Encode(), nil)
	req.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: sess.ID})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body = %s", w.Code, w.Body.String())
	}
}

// TestPARTenantScopedEndpoint 证明 per-tenant PAR 端点存在且绑定租户。
func TestPARTenantScopedEndpoint(t *testing.T) {
	r, _, _ := newOIDCRouter()
	q := authorizeParams()
	q.Del("tenant_id")
	requestURI := parRequestURI(t, r, "/t/t_1/oauth2/par", q)
	if !strings.Contains(requestURI, "urn:ietf:params:oauth:request_uri:") {
		t.Fatalf("request_uri = %q", requestURI)
	}
	// 用另一个租户的 authorize 使用该 request_uri 必须失败（跨域重放）。
	query := url.Values{"client_id": {"app1"}, "request_uri": {requestURI}}
	req := httptest.NewRequest("GET", "/t/t_2/oauth2/authorize?"+query.Encode(), nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("cross-tenant status = %d, want 400; body = %s", w.Code, w.Body.String())
	}
}

// TestPARRejectsUnregisteredRedirect 证明 PAR 与 authorize 一样校验
// redirect_uri 的登记与安全形态，未登记的调用方不会拿到 request_uri。
func TestPARRejectsUnregisteredRedirect(t *testing.T) {
	r, _, _ := newOIDCRouter()
	for _, redirect := range []string{
		"https://evil.example.com/cb",
		"https://app.example.com/cb#fragment",
		"",
	} {
		q := authorizeParams()
		q.Set("redirect_uri", redirect)
		w := pushPAR(t, r, "/oauth2/par", q)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "redirect_uri") {
			t.Fatalf("redirect_uri %q: status = %d body = %s", redirect, w.Code, w.Body.String())
		}
		if w.Header().Get("Location") != "" {
			t.Fatalf("PAR failure must not redirect: %q", w.Header().Get("Location"))
		}
	}
}

// TestPARRequiresOpenIDScope 证明 PAR 阶段拒绝缺少 openid 的 scope，
// 与 authorize 的强制 openid 校验保持一致。
func TestPARRequiresOpenIDScope(t *testing.T) {
	r, _, _ := newOIDCRouter()
	q := authorizeParams()
	q.Set("scope", "profile")
	w := pushPAR(t, r, "/oauth2/par", q)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_scope") ||
		!strings.Contains(w.Body.String(), "openid") {
		t.Fatalf("missing openid: status = %d body = %s", w.Code, w.Body.String())
	}
}

// capturingPARStore 记录最后一次推送的完整参数，用于断言 PAR 规范化结果。
type capturingPARStore struct {
	last parstore.Record
}

func (s *capturingPARStore) Push(_ context.Context, rec parstore.Record) (string, error) {
	s.last = rec
	return parstore.RequestURIPrefix + "captured", nil
}

func (s *capturingPARStore) Take(context.Context, string) (parstore.Record, error) {
	return parstore.Record{}, parstore.ErrInvalidRequestURI
}

// TestPARDefaultsEmptyResourceToUserinfo 证明未带 resource 时按默认
// iam-userinfo 校验并保存，authorize 阶段不会拿到空 resource。
func TestPARDefaultsEmptyResourceToUserinfo(t *testing.T) {
	store := &capturingPARStore{}
	r, _, _ := newOIDCRouter(func(opts *testsupport.OIDCRouterOptions) { opts.Pushed = store })
	q := authorizeParams()
	q.Del("resource")
	if w := pushPAR(t, r, "/oauth2/par", q); w.Code != http.StatusCreated {
		t.Fatalf("PAR status = %d, body = %s", w.Code, w.Body.String())
	}
	if got := store.last.Params.Get("resource"); got != oidc.UserinfoAudience {
		t.Fatalf("stored resource = %q, want %q", got, oidc.UserinfoAudience)
	}
}

// TestPARDefaultResourceMustBeRegistered 证明默认 resource 同样走客户端登记
// 校验：未登记 iam-userinfo 的客户端不能靠省略参数绕过。
func TestPARDefaultResourceMustBeRegistered(t *testing.T) {
	r, client, _ := newOIDCRouter()
	client.ResourceAudiences = []string{oidc.AdminAudience}
	q := authorizeParams()
	q.Del("resource")
	w := pushPAR(t, r, "/oauth2/par", q)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_target") {
		t.Fatalf("default resource: status = %d body = %s", w.Code, w.Body.String())
	}
}

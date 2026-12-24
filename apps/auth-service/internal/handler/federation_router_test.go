package handler_test

import (
	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion/completiontest"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"

	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/federation"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type fakeFederationProviders struct {
	providers map[string]*domain.IdentityProvider
}

func (f *fakeFederationProviders) Get(ctx context.Context, tenantID, key string) (*domain.IdentityProvider, error) {
	p, ok := f.providers[key]
	if !ok {
		return nil, federation.ErrProviderNotFound
	}
	return p, nil
}

func (f *fakeFederationProviders) List(ctx context.Context, tenantID string) ([]domain.IdentityProvider, error) {
	out := make([]domain.IdentityProvider, 0, len(f.providers))
	for _, p := range f.providers {
		out = append(out, *p)
	}
	return out, nil
}

type fakeFederationResolver struct{}

func (fakeFederationResolver) Resolve(ctx context.Context, tenantID, providerKey string, ident *domain.FederatedIdentity, cfg domain.IdPConfig) (*domain.User, error) {
	return &domain.User{ID: "u_federated", Status: "active", CredentialVersion: 1}, nil
}

func newFederationTestRouter(t *testing.T) http.Handler {
	t.Helper()
	samlProvider, err := federation.NewSAMLProvider(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	service := federation.NewService(
		&fakeFederationProviders{providers: map[string]*domain.IdentityProvider{
			"cas": {Key: "cas", Type: "cas", Name: "Campus CAS", Status: "active",
				Config: `{"cas":{"base_url":"https://cas.example.com"},"jit_provisioning":true}`},
		}},
		federation.NewMemoryStateStore(), fakeFederationResolver{}, sessionissue.NewStub(sso.NewMemoryStore()),
		"http://localhost:18080", samlProvider, completiontest.ForUser(&domain.User{ID: "u_federated", Status: "active", CredentialVersion: 1}, tenantadmission.NewStubAdmission()),
	)
	router := handler.NewFederationRouter(handler.FederationRouterDeps{Surface: httpsurface.New(httpsurface.Deps{}), Service: service, Subjects: handler.NewSubjectResolver(sso.NewMemoryStore(), nil), Limiter: ratelimit.NewNoop()})
	combined := handler.NewCombinedRouter(handler.CombinedRouterDeps{
		Surface: httpsurface.New(httpsurface.Deps{}), Federation: router,
	})
	return combined
}

func TestFederationNavigationFailuresAreReadable(t *testing.T) {
	router := newFederationTestRouter(t)
	for _, tc := range []struct{ method, path, tenant string }{
		{"GET", "/api/v1/federation/cas/callback?state=bad", "t_test"},
		{"GET", "/api/v1/federation/cas/link/callback?state=bad", "t_test"},
		{"GET", "/api/v1/federation/unknown/login", "t_test"},
		{"GET", "/api/v1/federation/cas/callback", ""},
		{"POST", "/saml/cas/acs", "t_test"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set("Accept", "text/html")
		req.Header.Set("X-Tenant-ID", tc.tenant)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code < 400 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") || strings.Contains(w.Body.String(), `"success":false`) {
			t.Fatalf("%s %s: %d %s", tc.method, tc.path, w.Code, w.Body.String())
		}
	}
}

func TestFederationRouterRequiresTenant(t *testing.T) {
	router := newFederationTestRouter(t)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/v1/federation/providers", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestFederationRouterListAndBegin(t *testing.T) {
	router := newFederationTestRouter(t)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/federation/providers", nil)
	req.Header.Set("X-Tenant-ID", "t_test")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "cas") {
		t.Fatalf("list: status=%d body=%s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet,
		"/api/v1/federation/cas/login?return_to="+url.QueryEscape("/dashboard"), nil)
	req.Header.Set("X-Tenant-ID", "t_test")
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusFound {
		t.Fatalf("begin: status=%d body=%s", w.Code, w.Body.String())
	}
	location := w.Header().Get("Location")
	if !strings.Contains(location, "state=") || !strings.Contains(location, "service=") {
		t.Fatalf("unexpected redirect: %s", location)
	}
}

func TestFederationRouterRejectsInvalidState(t *testing.T) {
	router := newFederationTestRouter(t)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/federation/cas/callback?state=bad&code=x", nil)
	req.Header.Set("X-Tenant-ID", "t_test")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}

// TestFederationLinkCallbackRouteRegistered 守护 AUTH-08 的另一半：
// BeginLink 生成的回跳地址 /link/callback 必须是真实注册的路由，
// 否则修好 URL 也只是把失败从「state 无效」换成「404」。
func TestFederationLinkCallbackRouteRegistered(t *testing.T) {
	router := newFederationTestRouter(t)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/federation/cas/link/callback?state=bad", nil)
	req.Header.Set("X-Tenant-ID", "t_test")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code == http.StatusNotFound {
		t.Fatalf("/link/callback is not registered: status=%d body=%s", w.Code, w.Body.String())
	}
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid link state must be 400, got status=%d body=%s", w.Code, w.Body.String())
	}
}

// TestFederationRouterRejectsUnsafeReturnTo 守护 AUTH-15 的端到端出口：
// "/\evil.com" 必须被拒为 400，既不能 302 到外站，也不能折成 503。
func TestFederationRouterRejectsUnsafeReturnTo(t *testing.T) {
	router := newFederationTestRouter(t)
	for _, returnTo := range []string{`/\evil.example.com`, `//evil.example.com`, "https://evil.example.com/"} {
		req := httptest.NewRequest(http.MethodGet,
			"/api/v1/federation/cas/login?return_to="+url.QueryEscape(returnTo), nil)
		req.Header.Set("X-Tenant-ID", "t_test")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%q: status=%d body=%s", returnTo, w.Code, w.Body.String())
		}
		if location := w.Header().Get("Location"); location != "" {
			t.Fatalf("%q: must not redirect, got Location=%s", returnTo, location)
		}
	}
}

func TestFederationRouterListsProviderNames(t *testing.T) {
	router := newFederationTestRouter(t)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/federation/providers", nil)
	req.Header.Set("X-Tenant-ID", "t_test")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	var response struct {
		Data struct {
			Providers []struct {
				Key      string `json:"key"`
				LoginURL string `json:"login_url"`
			} `json:"providers"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Data.Providers) != 1 || response.Data.Providers[0].Key != "cas" || response.Data.Providers[0].LoginURL == "" {
		t.Fatalf("unexpected response: %s", w.Body.String())
	}
}

// errorFederationProviders 让 List/Get 返回注入的错误，用于验证 federationError 的分类。
type errorFederationProviders struct{ err error }

func (f errorFederationProviders) Get(ctx context.Context, tenantID, key string) (*domain.IdentityProvider, error) {
	return nil, f.err
}

func (f errorFederationProviders) List(ctx context.Context, tenantID string) ([]domain.IdentityProvider, error) {
	return nil, f.err
}

func newFederationRouterWithProviders(t *testing.T, providers federation.ProviderStore) http.Handler {
	t.Helper()
	samlProvider, err := federation.NewSAMLProvider(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	service := federation.NewService(
		providers, federation.NewMemoryStateStore(), fakeFederationResolver{},
		sessionissue.NewStub(sso.NewMemoryStore()), "http://localhost:18080", samlProvider, completiontest.ForUser(&domain.User{ID: "u_federated", Status: "active", CredentialVersion: 1}, tenantadmission.NewStubAdmission()),
	)
	combined := handler.NewCombinedRouter(handler.CombinedRouterDeps{
		Surface: httpsurface.New(httpsurface.Deps{}),
		Federation: handler.NewFederationRouter(handler.FederationRouterDeps{
			Surface: httpsurface.New(httpsurface.Deps{}), Service: service,
			Subjects: handler.NewSubjectResolver(sso.NewMemoryStore(), nil),
			Limiter:  ratelimit.NewNoop(),
		}),
	})
	return combined
}

// TestFederationRouterFailsClosedOnProviderStoreFailure 是 C5a2-3 中 federationError 的行为断言：
// 未知错误必须是 503 STATE_UNAVAILABLE（不再是 401），且不得把 err.Error() 原文当文案外泄。
func TestFederationRouterFailsClosedOnProviderStoreFailure(t *testing.T) {
	const leaky = "ldap: dial tcp 10.0.0.1:389: connect: connection refused"
	router := newFederationRouterWithProviders(t, errorFederationProviders{err: errors.New(leaky)})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/federation/providers", nil)
	req.Header.Set("X-Tenant-ID", "t_test")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body = %s", w.Code, w.Body.String())
	}
	var env response.ErrorEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if env.Error.Code != response.CodeStateUnavailable {
		t.Fatalf("error.code = %q, want %q", env.Error.Code, response.CodeStateUnavailable)
	}
	if strings.Contains(w.Body.String(), "10.0.0.1") || strings.Contains(w.Body.String(), "connection refused") {
		t.Fatalf("response must not leak the underlying error, got %s", w.Body.String())
	}
}

// TestFederationRouterPreservesAPIError 守 errors.As 透传分支：精确 *APIError 不得被折叠。
func TestFederationRouterPreservesAPIError(t *testing.T) {
	router := newFederationRouterWithProviders(t, errorFederationProviders{
		err: response.NewAPIError(response.CodeForbidden, "provider disabled for tenant", nil),
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/federation/providers", nil)
	req.Header.Set("X-Tenant-ID", "t_test")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body = %s", w.Code, w.Body.String())
	}
	var env response.ErrorEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if env.Error.Code != response.CodeForbidden || env.Error.Message != "provider disabled for tenant" {
		t.Fatalf("api error not passed through: %+v", env.Error)
	}
}

// 回归：浏览器与外部 IdP 可通过 /t/:tenantID/... 路径租户路由完成联邦发现、发起与回调，
// 无需 X-Tenant-ID 请求头；且 ?format=json 返回 {redirect_url} 而非无条件 302。
func TestFederationPathTenantRoutesWorkWithoutHeader(t *testing.T) {
	router := newFederationTestRouter(t)

	// 1) 列表接口返回路径租户化的 login_url。
	wList := httptest.NewRecorder()
	router.ServeHTTP(wList, httptest.NewRequest(http.MethodGet, "/t/t_test/api/v1/federation/providers", nil))
	if wList.Code != http.StatusOK || !strings.Contains(wList.Body.String(), "/t/t_test/api/v1/federation/cas/login") {
		t.Fatalf("path-tenant list: status=%d body=%s", wList.Code, wList.Body.String())
	}

	// 2) ?format=json 返回 JSON redirect_url（前端 fetch 不被 302/CORS 锁死）。
	wJSON := httptest.NewRecorder()
	router.ServeHTTP(wJSON, httptest.NewRequest(http.MethodGet, "/t/t_test/api/v1/federation/cas/login?return_to=%2Fapp&format=json", nil))
	if wJSON.Code != http.StatusOK || !strings.Contains(wJSON.Body.String(), `"redirect_url"`) {
		t.Fatalf("json login begin: status=%d body=%s", wJSON.Code, wJSON.Body.String())
	}

	// 3) 路径租户回调（无 X-Tenant-ID）正常进入状态校验（400 state invalid），不再 400 TENANT_MISSING。
	wCB := httptest.NewRecorder()
	router.ServeHTTP(wCB, httptest.NewRequest(http.MethodGet, "/t/t_test/api/v1/federation/cas/callback?state=bad", nil))
	if wCB.Code != http.StatusBadRequest || strings.Contains(wCB.Body.String(), "TENANT_MISSING") {
		t.Fatalf("path-tenant callback: status=%d body=%s", wCB.Code, wCB.Body.String())
	}
}

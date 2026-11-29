package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/federation"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/domain"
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
	return &domain.User{ID: "u_federated", Status: "active"}, nil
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
		"http://localhost:18080", samlProvider,
	)
	router := handler.NewFederationRouter(service)
	combined := handler.NewCombinedRouter(nil, nil)
	combined.SetFederation(router)
	return combined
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

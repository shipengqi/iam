package handler_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/secret"
)

type fakeIDPRepo struct {
	providers map[string]*domain.IdentityProvider
}

func (f *fakeIDPRepo) Create(ctx context.Context, p *domain.IdentityProvider) error {
	copy := *p
	f.providers[p.Key] = &copy
	return nil
}

func (f *fakeIDPRepo) Get(ctx context.Context, tenantID, key string) (*domain.IdentityProvider, error) {
	p, ok := f.providers[key]
	if !ok {
		return nil, repository.ErrNotFound
	}
	return p, nil
}

func (f *fakeIDPRepo) List(ctx context.Context, tenantID string) ([]domain.IdentityProvider, error) {
	out := make([]domain.IdentityProvider, 0, len(f.providers))
	for _, p := range f.providers {
		out = append(out, *p)
	}
	return out, nil
}

func (f *fakeIDPRepo) Update(ctx context.Context, tenantID, key, name, config, status string) error {
	p, ok := f.providers[key]
	if !ok {
		return repository.ErrNotFound
	}
	if name != "" {
		p.Name = name
	}
	if config != "" {
		p.Config = config
	}
	if status != "" {
		p.Status = status
	}
	return nil
}

func (f *fakeIDPRepo) Delete(ctx context.Context, tenantID, key string) error {
	delete(f.providers, key)
	return nil
}

type fakeSCIMTokenRepo struct {
	tokens map[string]*domain.SCIMToken
}

func (f *fakeSCIMTokenRepo) Create(ctx context.Context, token *domain.SCIMToken) error {
	copy := *token
	f.tokens[token.ID] = &copy
	return nil
}

func (f *fakeSCIMTokenRepo) GetByHash(ctx context.Context, hash string) (*domain.SCIMToken, error) {
	for _, token := range f.tokens {
		if token.TokenHash == hash {
			return token, nil
		}
	}
	return nil, repository.ErrNotFound
}

func (f *fakeSCIMTokenRepo) List(ctx context.Context, tenantID string) ([]domain.SCIMToken, error) {
	out := make([]domain.SCIMToken, 0, len(f.tokens))
	for _, token := range f.tokens {
		out = append(out, *token)
	}
	return out, nil
}

func (f *fakeSCIMTokenRepo) Revoke(ctx context.Context, tenantID, id string) error {
	token, ok := f.tokens[id]
	if !ok {
		return errors.New("not found")
	}
	now := time.Now().UTC()
	token.RevokedAt = &now
	return nil
}

func (f *fakeSCIMTokenRepo) Touch(ctx context.Context, tenantID, id string) error { return nil }

func newFederationConfigRouter(t *testing.T) (http.Handler, *fakeIDPRepo, *fakeSCIMTokenRepo) {
	t.Helper()
	idps := &fakeIDPRepo{providers: map[string]*domain.IdentityProvider{}}
	tokens := &fakeSCIMTokenRepo{tokens: map[string]*domain.SCIMToken{}}
	userRepo := repository.NewMemoryUserRepository()
	ctx := domain.WithTenant(context.Background(), "t_test")
	_ = userRepo.Create(ctx, &domain.User{ID: "u_scim", TenantID: "t_test", Username: "scim-subject", Phone: "13800000002", Status: "active"})
	userSvc := service.NewUserService(userRepo, repository.NewMemoryOrgRepository())
	router := handler.NewRouter(nil, nil, userSvc,
		handler.WithFederationConfig(idps, tokens))
	return router, idps, tokens
}

func federationRequest(router http.Handler, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tenant-ID", "t_test")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func TestIdentityProviderConfigEndpointsAndEncryption(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", "federation-config-key")
	router, idps, _ := newFederationConfigRouter(t)
	config := `{"jit_provisioning":true,"oidc":{"issuer":"https://idp.example.com","client_id":"cid","client_secret":"topsecret"}}`
	body := `{"key":"corp","type":"oidc","name":"Corp IdP","config":` + config + `}`
	w := federationRequest(router, http.MethodPost, "/api/v1/identity-providers", body)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: status=%d body=%s", w.Code, w.Body.String())
	}
	stored := idps.providers["corp"]
	if stored == nil || !strings.HasPrefix(stored.Config, secret.Prefix) || strings.Contains(stored.Config, "topsecret") {
		t.Fatalf("config was not encrypted: %+v", stored)
	}
	decrypted, err := secret.Decrypt(stored.Config)
	if err != nil || !strings.Contains(decrypted, "topsecret") {
		t.Fatalf("decrypt: %s %v", decrypted, err)
	}

	w = federationRequest(router, http.MethodGet, "/api/v1/identity-providers", "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "topsecret") {
		t.Fatalf("list should decrypt for admin: status=%d body=%s", w.Code, w.Body.String())
	}

	w = federationRequest(router, http.MethodPut, "/api/v1/identity-providers/corp",
		`{"name":"Renamed","config":`+config+`}`)
	if w.Code != http.StatusOK {
		t.Fatalf("update: status=%d body=%s", w.Code, w.Body.String())
	}
	if idps.providers["corp"].Name != "Renamed" || !strings.HasPrefix(idps.providers["corp"].Config, secret.Prefix) {
		t.Fatalf("unexpected update: %+v", idps.providers["corp"])
	}

	w = federationRequest(router, http.MethodDelete, "/api/v1/identity-providers/corp", "")
	if w.Code != http.StatusOK || idps.providers["corp"] != nil {
		t.Fatalf("delete failed: status=%d", w.Code)
	}
}

func TestIdentityProviderRejectsInvalidType(t *testing.T) {
	router, _, _ := newFederationConfigRouter(t)
	w := federationRequest(router, http.MethodPost, "/api/v1/identity-providers",
		`{"key":"bad","type":"unknown","config":"{}"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestSCIMTokenEndpoints(t *testing.T) {
	router, _, tokens := newFederationConfigRouter(t)
	w := federationRequest(router, http.MethodPost, "/api/v1/scim-tokens", `{"name":"hr","user_id":"u_scim"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: status=%d body=%s", w.Code, w.Body.String())
	}
	var created struct {
		Data struct {
			ID    string `json:"id"`
			Token string `json:"token"`
			Hash  string `json:"token_hash"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Data.Token == "" || created.Data.ID == "" || created.Data.Hash != "" {
		t.Fatalf("unexpected token response: %s", w.Body.String())
	}
	sum := sha256.Sum256([]byte(created.Data.Token))
	stored := tokens.tokens[created.Data.ID]
	if stored == nil || stored.TokenHash != hex.EncodeToString(sum[:]) {
		t.Fatalf("token hash mismatch: %+v", stored)
	}

	w = federationRequest(router, http.MethodGet, "/api/v1/scim-tokens", "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), created.Data.ID) {
		t.Fatalf("list: status=%d body=%s", w.Code, w.Body.String())
	}
	w = federationRequest(router, http.MethodDelete, "/api/v1/scim-tokens/"+created.Data.ID, "")
	if w.Code != http.StatusOK || tokens.tokens[created.Data.ID].RevokedAt == nil {
		t.Fatalf("revoke failed: status=%d", w.Code)
	}
}

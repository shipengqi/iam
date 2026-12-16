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
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/secret"
)

// idpMask 必须与 handler 的掩码占位符一致。
const idpMask = "••••"

const oidcTestConfig = `{"jit_provisioning":true,"oidc":{"issuer":"https://idp.example.com","client_id":"cid","client_secret":"topsecret"}}`

// fakeIDPRepo 模拟生产仓储：接口上收发明文配置，落库列是加密后的 JSONB 文本。
type fakeIDPRepo struct {
	providers map[string]*domain.IdentityProvider
	stored    map[string]string
}

func (f *fakeIDPRepo) Create(ctx context.Context, p *domain.IdentityProvider) error {
	stored, err := secret.EncryptJSON(p.Config)
	if err != nil {
		return err
	}
	f.stored[p.Key] = stored
	copy := *p
	f.providers[p.Key] = &copy
	return nil
}

// plaintext 解出落库列的明文，模拟仓储读出时的解密。
func (f *fakeIDPRepo) plaintext(key string) (string, error) {
	stored, ok := f.stored[key]
	if !ok {
		return "", repository.ErrNotFound
	}
	return secret.Decrypt(stored)
}

func (f *fakeIDPRepo) Get(ctx context.Context, key string) (*domain.IdentityProvider, error) {
	p, ok := f.providers[key]
	if !ok {
		return nil, repository.ErrNotFound
	}
	config, err := f.plaintext(key)
	if err != nil {
		return nil, err
	}
	copy := *p
	copy.Config = config
	return &copy, nil
}

func (f *fakeIDPRepo) List(ctx context.Context) ([]domain.IdentityProvider, error) {
	out := make([]domain.IdentityProvider, 0, len(f.providers))
	for key := range f.providers {
		provider, err := f.Get(ctx, key)
		if err != nil {
			return nil, err
		}
		out = append(out, *provider)
	}
	return out, nil
}

func (f *fakeIDPRepo) Update(ctx context.Context, key, name, config, status string) error {
	p, ok := f.providers[key]
	if !ok {
		return repository.ErrNotFound
	}
	if config != "" {
		stored, err := secret.EncryptJSON(config)
		if err != nil {
			return err
		}
		f.stored[key] = stored
		p.Config = config
	}
	if name != "" {
		p.Name = name
	}
	if status != "" {
		p.Status = status
	}
	return nil
}

func (f *fakeIDPRepo) Delete(ctx context.Context, key string) error {
	delete(f.providers, key)
	delete(f.stored, key)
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

func (f *fakeSCIMTokenRepo) List(ctx context.Context) ([]domain.SCIMToken, error) {
	out := make([]domain.SCIMToken, 0, len(f.tokens))
	for _, token := range f.tokens {
		out = append(out, *token)
	}
	return out, nil
}

func (f *fakeSCIMTokenRepo) Revoke(ctx context.Context, id string) error {
	token, ok := f.tokens[id]
	if !ok {
		return errors.New("not found")
	}
	now := time.Now().UTC()
	token.RevokedAt = &now
	return nil
}

func (f *fakeSCIMTokenRepo) Touch(ctx context.Context, id string) error { return nil }

func newFederationConfigRouter(t *testing.T) (http.Handler, *fakeIDPRepo, *fakeSCIMTokenRepo) {
	t.Helper()
	idps := &fakeIDPRepo{
		providers: map[string]*domain.IdentityProvider{},
		stored:    map[string]string{},
	}
	tokens := &fakeSCIMTokenRepo{tokens: map[string]*domain.SCIMToken{}}
	userRepo := repository.NewMemoryUserRepository()
	ctx := domain.WithTenant(context.Background(), "t_test")
	_ = userRepo.Create(ctx, &domain.User{ID: "u_scim", TenantID: "t_test", Username: "scim-subject", Phone: "13800000002", Status: "active"})
	userSvc := newUserSvcForTest(userRepo, repository.NewMemoryOrgRepository())
	deps := fullRouterDeps(nil, nil, userSvc, nil, userRepo)
	deps.IdPSvc = service.NewIdPService(idps)
	deps.SCIMTokenSvc = service.NewSCIMTokenService(tokens, userSvc, testsupport.TenantWideScope{})
	router := handler.NewRouter(deps)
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

// listConfigs 取出 list 响应里每个 IdP 的 config 文本。
func listConfigs(t *testing.T, body []byte) map[string]string {
	t.Helper()
	var resp struct {
		Data struct {
			Providers []struct {
				Key    string `json:"key"`
				Config string `json:"config"`
			} `json:"providers"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode list response: %v (%s)", err, body)
	}
	out := make(map[string]string, len(resp.Data.Providers))
	for _, p := range resp.Data.Providers {
		out[p.Key] = p.Config
	}
	return out
}

// nestedSecret 定位 oidc.client_secret 这类嵌套敏感值。
func nestedSecret(t *testing.T, config, provider string) string {
	t.Helper()
	var parsed map[string]any
	if err := json.Unmarshal([]byte(config), &parsed); err != nil {
		t.Fatalf("decode config %q: %v", config, err)
	}
	block, ok := parsed[provider].(map[string]any)
	if !ok {
		t.Fatalf("config %q has no %q block", config, provider)
	}
	value, _ := block["client_secret"].(string)
	return value
}

func TestIdPCreateEncryptsAtRestAndMasksResponse(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", secret.DevKeyBase64)
	router, idps, _ := newFederationConfigRouter(t)

	w := federationRequest(router, http.MethodPost, "/api/v1/identity-providers",
		`{"key":"corp","type":"oidc","name":"Corp IdP","config":`+oidcTestConfig+`}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: status=%d body=%s", w.Code, w.Body.String())
	}
	if body := w.Body.String(); strings.Contains(body, "topsecret") || !strings.Contains(body, idpMask) {
		t.Fatalf("create response must be masked, got %s", body)
	}

	stored := idps.stored["corp"]
	if !json.Valid([]byte(stored)) {
		t.Fatalf("stored config must be valid JSON (jsonb), got %q", stored)
	}
	var ciphertext string
	if err := json.Unmarshal([]byte(stored), &ciphertext); err != nil || !strings.HasPrefix(ciphertext, secret.Prefix) {
		t.Fatalf("stored config must be a JSON string ciphertext, got %q (%v)", stored, err)
	}
	if strings.Contains(stored, "topsecret") {
		t.Fatalf("stored config leaked plaintext: %q", stored)
	}
	plain, err := secret.Decrypt(stored)
	if err != nil || !strings.Contains(plain, "topsecret") {
		t.Fatalf("decrypt stored config: %s %v", plain, err)
	}

	w = federationRequest(router, http.MethodDelete, "/api/v1/identity-providers/corp", "")
	if w.Code != http.StatusOK || idps.providers["corp"] != nil {
		t.Fatalf("delete failed: status=%d", w.Code)
	}
}

func TestIdPListReturnsMaskedConfigOnly(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", secret.DevKeyBase64)
	router, _, _ := newFederationConfigRouter(t)
	w := federationRequest(router, http.MethodPost, "/api/v1/identity-providers",
		`{"key":"corp","type":"oidc","name":"Corp IdP","config":`+oidcTestConfig+`}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: status=%d body=%s", w.Code, w.Body.String())
	}

	w = federationRequest(router, http.MethodGet, "/api/v1/identity-providers", "")
	if w.Code != http.StatusOK {
		t.Fatalf("list: status=%d body=%s", w.Code, w.Body.String())
	}
	if body := w.Body.String(); strings.Contains(body, "topsecret") {
		t.Fatalf("list leaked plaintext secret: %s", body)
	}
	config := listConfigs(t, w.Body.Bytes())["corp"]
	if secret := nestedSecret(t, config, "oidc"); secret != idpMask {
		t.Fatalf("oidc.client_secret must be masked, got %q", secret)
	}
	// 非敏感键保持原值，前端仍能编辑。
	if !strings.Contains(config, "https://idp.example.com") || !strings.Contains(config, `"cid"`) {
		t.Fatalf("non-sensitive fields must be preserved: %s", config)
	}
}

func TestIdPUpdateWithMaskedConfigKeepsStoredSecret(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", secret.DevKeyBase64)
	router, idps, _ := newFederationConfigRouter(t)
	w := federationRequest(router, http.MethodPost, "/api/v1/identity-providers",
		`{"key":"corp","type":"oidc","name":"Corp IdP","config":`+oidcTestConfig+`}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: status=%d body=%s", w.Code, w.Body.String())
	}
	original := idps.stored["corp"]
	masked := listConfigs(t, federationRequest(router, http.MethodGet, "/api/v1/identity-providers", "").Body.Bytes())["corp"]

	// 原样回传掩码：视为未修改，加密值原封不动。
	w = federationRequest(router, http.MethodPut, "/api/v1/identity-providers/corp",
		`{"name":"Renamed","config":`+masked+`}`)
	if w.Code != http.StatusOK {
		t.Fatalf("update: status=%d body=%s", w.Code, w.Body.String())
	}
	if idps.providers["corp"].Name != "Renamed" {
		t.Fatalf("name not updated: %+v", idps.providers["corp"])
	}
	if idps.stored["corp"] != original {
		t.Fatalf("masked round-trip must not rewrite ciphertext:\nold=%q\nnew=%q", original, idps.stored["corp"])
	}

	// 掩码 + 修改非敏感字段：密文轮换，但敏感值仍是原值。
	edited := strings.Replace(masked, "https://idp.example.com", "https://idp2.example.com", 1)
	w = federationRequest(router, http.MethodPut, "/api/v1/identity-providers/corp",
		`{"config":`+edited+`}`)
	if w.Code != http.StatusOK {
		t.Fatalf("update with masked secret: status=%d body=%s", w.Code, w.Body.String())
	}
	plain, err := secret.Decrypt(idps.stored["corp"])
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !strings.Contains(plain, "topsecret") || strings.Contains(plain, idpMask) {
		t.Fatalf("masked value overwrote the real secret: %s", plain)
	}
	if !strings.Contains(plain, "https://idp2.example.com") {
		t.Fatalf("non-sensitive edit lost: %s", plain)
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
	// ADMIN-27：Token 哈希不得通过 JSON 响应泄露。
	if listBody := w.Body.String(); strings.Contains(listBody, stored.TokenHash) || strings.Contains(listBody, "token_hash") {
		t.Fatalf("list leaked token hash: %s", listBody)
	}
	w = federationRequest(router, http.MethodDelete, "/api/v1/scim-tokens/"+created.Data.ID, "")
	if w.Code != http.StatusOK || tokens.tokens[created.Data.ID].RevokedAt == nil {
		t.Fatalf("revoke failed: status=%d", w.Code)
	}
}

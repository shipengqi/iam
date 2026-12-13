package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type memIDPRepo struct {
	mu        sync.Mutex
	providers map[string]*domain.IdentityProvider
	updates   int
}

func newMemIDPRepo() *memIDPRepo {
	return &memIDPRepo{providers: map[string]*domain.IdentityProvider{}}
}

func (r *memIDPRepo) Create(_ context.Context, p *domain.IdentityProvider) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.providers[p.Key]; ok {
		return errors.New("duplicate key")
	}
	copy := *p
	r.providers[p.Key] = &copy
	return nil
}

func (r *memIDPRepo) Get(_ context.Context, key string) (*domain.IdentityProvider, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.providers[key]
	if !ok {
		return nil, repository.ErrNotFound
	}
	copy := *p
	return &copy, nil
}

func (r *memIDPRepo) List(context.Context) ([]domain.IdentityProvider, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]domain.IdentityProvider, 0, len(r.providers))
	for _, p := range r.providers {
		out = append(out, *p)
	}
	return out, nil
}

func (r *memIDPRepo) Update(_ context.Context, key, name, config, status string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.providers[key]
	if !ok {
		return repository.ErrNotFound
	}
	r.updates++
	if config != "" {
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

func (r *memIDPRepo) Delete(_ context.Context, key string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.providers, key)
	return nil
}

const oidcConfig = `{"oidc":{"issuer":"https://idp.example.com","client_id":"cid","client_secret":"topsecret"}}`

func idpCtx() context.Context { return domain.WithTenant(context.Background(), "t_idp") }

func TestIdPCreateGeneratesIdentityAndMasksSecrets(t *testing.T) {
	repo := newMemIDPRepo()
	svc := service.NewIdPService(repo)

	provider, err := svc.Create(idpCtx(), service.IdPCreateInput{
		Key: "corp", Type: "oidc", Config: json.RawMessage(oidcConfig),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(provider.ID, "idp_") {
		t.Fatalf("id must come from service generator, got %q", provider.ID)
	}
	if provider.Status != "active" || provider.CreatedAt.IsZero() || provider.UpdatedAt.IsZero() {
		t.Fatalf("timestamps/status wrong: %+v", provider)
	}
	if provider.Name != "corp" {
		t.Fatalf("empty name should fall back to key, got %q", provider.Name)
	}
	if strings.Contains(provider.Config, "topsecret") {
		t.Fatalf("response config must be masked: %s", provider.Config)
	}
	stored, _ := repo.Get(idpCtx(), "corp")
	if !strings.Contains(stored.Config, "topsecret") {
		t.Fatalf("repository must receive plaintext config: %s", stored.Config)
	}
}

func TestIdPCreateRejectsDuplicateKey(t *testing.T) {
	svc := service.NewIdPService(newMemIDPRepo())
	in := service.IdPCreateInput{Key: "corp", Type: "oidc", Config: json.RawMessage(oidcConfig)}
	if _, err := svc.Create(idpCtx(), in); err != nil {
		t.Fatal(err)
	}
	_, err := svc.Create(idpCtx(), in)
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeConflict || apiErr.HTTPStatus != 409 {
		t.Fatalf("duplicate key must be 409, got %v", err)
	}
}

func TestIdPCreateRejectsInvalidTypeAndConfig(t *testing.T) {
	svc := service.NewIdPService(newMemIDPRepo())
	cases := []service.IdPCreateInput{
		{Key: "bad type", Type: "oidc", Config: json.RawMessage(oidcConfig)},
		{Key: "bad", Type: "unknown", Config: json.RawMessage(oidcConfig)},
		{Key: "bad", Type: "oidc", Config: json.RawMessage(`{"oidc":{}}`)},
	}
	for _, in := range cases {
		_, err := svc.Create(idpCtx(), in)
		var apiErr *response.APIError
		if !errors.As(err, &apiErr) || apiErr.Code != response.CodeValidation {
			t.Fatalf("want validation error for %+v, got %v", in, err)
		}
	}
}

func TestIdPUpdateKeepsMaskedSecretAndSkipsNoopRewrite(t *testing.T) {
	repo := newMemIDPRepo()
	svc := service.NewIdPService(repo)
	created, err := svc.Create(idpCtx(), service.IdPCreateInput{Key: "corp", Type: "oidc", Config: json.RawMessage(oidcConfig)})
	if err != nil {
		t.Fatal(err)
	}

	// 原样回传掩码：语义未变，不应重写配置。
	if err := svc.Update(idpCtx(), "corp", service.IdPUpdateInput{Name: "Renamed", Config: json.RawMessage(created.Config)}); err != nil {
		t.Fatal(err)
	}
	stored, _ := repo.Get(idpCtx(), "corp")
	if stored.Name != "Renamed" || !strings.Contains(stored.Config, "topsecret") {
		t.Fatalf("no-op config update should keep secret: %+v", stored)
	}

	// 掩码 + 修改非敏感字段：写入合并后的明文，敏感值仍是原值。
	edited := strings.Replace(created.Config, "https://idp.example.com", "https://idp2.example.com", 1)
	if err := svc.Update(idpCtx(), "corp", service.IdPUpdateInput{Config: json.RawMessage(edited)}); err != nil {
		t.Fatal(err)
	}
	stored, _ = repo.Get(idpCtx(), "corp")
	if !strings.Contains(stored.Config, "topsecret") || strings.Contains(stored.Config, "••••") {
		t.Fatalf("masked value overwrote real secret: %s", stored.Config)
	}
	if !strings.Contains(stored.Config, "https://idp2.example.com") {
		t.Fatalf("non-sensitive edit lost: %s", stored.Config)
	}
}

func configValue(t *testing.T, raw, section, key string) string {
	t.Helper()
	var cfg map[string]map[string]any
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	value, ok := cfg[section][key].(string)
	if !ok {
		t.Fatalf("config %s.%s missing or not a string: %s", section, key, raw)
	}
	return value
}

func TestIdPUpdateDeepMergesSensitiveKeys(t *testing.T) {
	cases := []struct {
		name     string
		incoming string
		want     string
	}{
		{"issuer-only keeps secret", `{"oidc":{"issuer":"https://new.example.com","client_id":"cid"}}`, "topsecret"},
		{"mask keeps secret", `{"oidc":{"issuer":"https://new.example.com","client_id":"cid","client_secret":"••••"}}`, "topsecret"},
		{"empty secret means unchanged", `{"oidc":{"issuer":"https://new.example.com","client_id":"cid","client_secret":""}}`, "topsecret"},
		{"fresh secret overwrites", `{"oidc":{"issuer":"https://new.example.com","client_id":"cid","client_secret":"rotated"}}`, "rotated"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := newMemIDPRepo()
			svc := service.NewIdPService(repo)
			if _, err := svc.Create(idpCtx(), service.IdPCreateInput{Key: "corp", Type: "oidc", Config: json.RawMessage(oidcConfig)}); err != nil {
				t.Fatal(err)
			}
			if err := svc.Update(idpCtx(), "corp", service.IdPUpdateInput{Config: json.RawMessage(tc.incoming)}); err != nil {
				t.Fatal(err)
			}
			stored, _ := repo.Get(idpCtx(), "corp")
			if got := configValue(t, stored.Config, "oidc", "client_secret"); got != tc.want {
				t.Fatalf("client_secret = %q, want %q; config: %s", got, tc.want, stored.Config)
			}
			if got := configValue(t, stored.Config, "oidc", "issuer"); got != "https://new.example.com" {
				t.Fatalf("non-sensitive field not updated: %s", stored.Config)
			}
		})
	}
}

func TestIdPUpdateDeepMergesNonSensitiveAndNestedProviders(t *testing.T) {
	// 非敏感键的空串是显式清空；敏感键的空串由上面的用例覆盖为「未修改」。
	repo := newMemIDPRepo()
	svc := service.NewIdPService(repo)
	seed := `{"oidc":{"issuer":"https://old.example.com","client_id":"cid","client_secret":"topsecret","scopes":["openid"]}}`
	if _, err := svc.Create(idpCtx(), service.IdPCreateInput{Key: "corp", Type: "oidc", Config: json.RawMessage(seed)}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Update(idpCtx(), "corp", service.IdPUpdateInput{Config: json.RawMessage(`{"oidc":{"issuer":"https://new.example.com","scopes":[]}}`)}); err != nil {
		t.Fatal(err)
	}
	stored, _ := repo.Get(idpCtx(), "corp")
	var cfg struct {
		OIDC struct {
			Issuer       string   `json:"issuer"`
			ClientID     string   `json:"client_id"`
			ClientSecret string   `json:"client_secret"`
			Scopes       []string `json:"scopes"`
		} `json:"oidc"`
	}
	if err := json.Unmarshal([]byte(stored.Config), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.OIDC.ClientID != "cid" || cfg.OIDC.ClientSecret != "topsecret" {
		t.Fatalf("missing keys must survive merge: %s", stored.Config)
	}
	if cfg.OIDC.Issuer != "https://new.example.com" || cfg.OIDC.Scopes == nil || len(cfg.OIDC.Scopes) != 0 {
		t.Fatalf("non-sensitive fields must follow incoming, including explicit clear: %s", stored.Config)
	}

	// 各 provider 的嵌套结构走同一套递归合并，而不是按类型逐一分支。
	providers := []struct {
		key, providerType, seed, incoming, section, secretKey, want string
	}{
		{"gh", "github", `{"github":{"client_id":"cid","client_secret":"ghsecret"}}`, `{"github":{"client_id":"cid2"}}`, "github", "client_secret", "ghsecret"},
		{"wx", "wechat_mp", `{"wechat_mp":{"app_id":"wx","app_secret":"wxsecret"}}`, `{"wechat_mp":{"app_id":"wx2"}}`, "wechat_mp", "app_secret", "wxsecret"},
		{"ali", "alipay", `{"alipay":{"app_id":"ali","private_key":"pk","alipay_public_key":"pub"}}`, `{"alipay":{"app_id":"ali2"}}`, "alipay", "private_key", "pk"},
		{"dir", "ldap", `{"ldap":{"url":"ldaps://old.example.com","base_dn":"dc=x","bind_password":"bp"}}`, `{"ldap":{"url":"ldaps://new.example.com"}}`, "ldap", "bind_password", "bp"},
		{"saml", "saml", `{"saml":{"metadata_xml":"<xml/>","private_key":"sk"}}`, `{"saml":{"metadata_xml":"<xml2/>"}}`, "saml", "private_key", "sk"},
	}
	for _, p := range providers {
		t.Run(p.key, func(t *testing.T) {
			repo := newMemIDPRepo()
			svc := service.NewIdPService(repo)
			if _, err := svc.Create(idpCtx(), service.IdPCreateInput{Key: p.key, Type: p.providerType, Config: json.RawMessage(p.seed)}); err != nil {
				t.Fatal(err)
			}
			if err := svc.Update(idpCtx(), p.key, service.IdPUpdateInput{Config: json.RawMessage(p.incoming)}); err != nil {
				t.Fatal(err)
			}
			stored, _ := repo.Get(idpCtx(), p.key)
			if got := configValue(t, stored.Config, p.section, p.secretKey); got != p.want {
				t.Fatalf("%s.%s = %q, want %q; config: %s", p.section, p.secretKey, got, p.want, stored.Config)
			}
		})
	}
}

func TestIdPUpdateRejectsInvalidStatus(t *testing.T) {
	svc := service.NewIdPService(newMemIDPRepo())
	err := svc.Update(idpCtx(), "missing", service.IdPUpdateInput{Status: "paused"})
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeValidation {
		t.Fatalf("invalid status must fail validation before repo write, got %v", err)
	}
}

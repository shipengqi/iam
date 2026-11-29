package federation

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
)

const DefaultStateTTL = 5 * time.Minute

type Service struct {
	providers ProviderStore
	states    StateStore
	resolver  UserResolver
	sessions  sso.Store
	admission tenantadmission.TenantAdmission
	issuer    string
	adapters  map[string]Provider
}

func NewService(providers ProviderStore, states StateStore, resolver UserResolver, sessions sso.Store, configs usecase.ConfigReader, issuer string, samlProvider *SAMLProvider) *Service {
	adapters := map[string]Provider{
		"oidc":       OIDCProvider{},
		"github":     GitHubProvider{},
		"cas":        CASProvider{},
		"ldap":       LDAPProvider{},
		"wechat_mp":  WeChatMPProvider{},
		"wechat_web": WeChatWebProvider{},
		"alipay":     AlipayProvider{},
	}
	if samlProvider != nil {
		adapters["saml"] = samlProvider
	}
	return &Service{
		providers: providers, states: states, resolver: resolver,
		sessions: sessions, admission: tenantadmission.AdaptLegacy(configs),
		issuer: strings.TrimSuffix(issuer, "/"), adapters: adapters,
	}
}

// SetAdmission 注入租户准入 seam（生产路径必须调用，覆盖 deprecated 兼容层）。
func (s *Service) SetAdmission(a tenantadmission.TenantAdmission) { s.admission = a }

type ProviderInfo struct {
	Key      string `json:"key"`
	Type     string `json:"type"`
	Name     string `json:"name"`
	LoginURL string `json:"login_url,omitempty"`
}

func (s *Service) List(ctx context.Context, tenantID string) ([]ProviderInfo, error) {
	rows, err := s.providers.List(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := make([]ProviderInfo, 0, len(rows))
	for _, row := range rows {
		if _, ok := s.adapters[row.Type]; !ok {
			continue
		}
		info := ProviderInfo{Key: row.Key, Type: row.Type, Name: row.Name}
		if row.Type != "ldap" {
			info.LoginURL = fmt.Sprintf("/api/v1/federation/%s/login?return_to=%%2F", url.PathEscape(row.Key))
		}
		out = append(out, info)
	}
	return out, nil
}

func (s *Service) callbackURL(key string) string {
	return s.issuer + "/api/v1/federation/" + url.PathEscape(key) + "/callback"
}

// safeReturnURL 防止开放重定向：只接受站内相对路径或与 AUTH_ISSUER 同源的绝对 URL。
func (s *Service) safeReturnURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "/", nil
	}
	if strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "//") {
		return raw, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("federation: invalid return_to")
	}
	base, err := url.Parse(s.issuer)
	if err != nil {
		return "", err
	}
	if u.Scheme != base.Scheme || u.Host != base.Host {
		return "", errors.New("federation: return_to must be same-origin")
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u.RequestURI(), nil
}

func (s *Service) Begin(ctx context.Context, tenantID, key, returnTo string) (BeginResult, error) {
	provider, err := s.providers.Get(ctx, tenantID, key)
	if err != nil {
		return BeginResult{}, err
	}
	adapter, ok := s.adapters[provider.Type]
	if !ok {
		return BeginResult{}, fmt.Errorf("federation: unsupported provider type %q", provider.Type)
	}
	cfg, err := domain.ParseIdPConfig(provider.Config)
	if err != nil {
		return BeginResult{}, err
	}
	safeURL, err := s.safeReturnURL(returnTo)
	if err != nil {
		return BeginResult{}, err
	}
	state := randomToken(32)
	stateData := StateData{ProviderKey: key, ReturnURL: safeURL}
	callbackURL := s.callbackURL(key)
	if provider.Type == "cas" {
		callbackURL += "?state=" + url.QueryEscape(state)
	}
	result, err := adapter.Begin(ctx, provider, cfg, callbackURL, state, &stateData)
	if err != nil {
		return BeginResult{}, err
	}
	if err := s.states.Save(ctx, tenantID, state, stateData, DefaultStateTTL); err != nil {
		return BeginResult{}, err
	}
	if result.FormFields == nil {
		result.FormFields = map[string]string{}
	}
	result.FormFields["state"] = state
	return result, nil
}

// Callback 完成协议回调、身份解析与 SSO Session 创建。
func (s *Service) Callback(ctx context.Context, tenantID, key, state string, req *http.Request) (*domain.User, *sso.Session, string, error) {
	stateData, err := s.states.Take(ctx, tenantID, state)
	if err != nil {
		return nil, nil, "", err
	}
	if stateData.ProviderKey != key {
		return nil, nil, "", ErrStateInvalid
	}
	provider, err := s.providers.Get(ctx, tenantID, key)
	if err != nil {
		return nil, nil, "", err
	}
	adapter, ok := s.adapters[provider.Type]
	if !ok {
		return nil, nil, "", fmt.Errorf("federation: unsupported provider type %q", provider.Type)
	}
	cfg, err := domain.ParseIdPConfig(provider.Config)
	if err != nil {
		return nil, nil, "", err
	}
	callbackURL := s.callbackURL(key)
	if provider.Type == "cas" {
		callbackURL += "?state=" + url.QueryEscape(state)
	}
	identity, err := adapter.Authenticate(ctx, provider, cfg, callbackURL, req, stateData)
	if err != nil {
		return nil, nil, "", err
	}
	user, err := s.resolver.Resolve(ctx, tenantID, key, identity, cfg)
	if err != nil {
		return nil, nil, "", err
	}
	session, err := s.createSession(ctx, tenantID, user.ID)
	if err != nil {
		return nil, nil, "", err
	}
	return user, session, stateData.ReturnURL, nil
}

// PasswordLogin 用于 LDAP 这类直接提交凭据的 IdP。
func (s *Service) PasswordLogin(ctx context.Context, tenantID, key string, req *http.Request) (*domain.User, *sso.Session, error) {
	provider, err := s.providers.Get(ctx, tenantID, key)
	if err != nil {
		return nil, nil, err
	}
	if provider.Type != "ldap" {
		return nil, nil, errors.New("federation: provider does not accept password login")
	}
	adapter, ok := s.adapters["ldap"]
	if !ok {
		return nil, nil, errors.New("federation: ldap adapter not configured")
	}
	cfg, err := domain.ParseIdPConfig(provider.Config)
	if err != nil {
		return nil, nil, err
	}
	identity, err := adapter.Authenticate(ctx, provider, cfg, "", req, StateData{})
	if err != nil {
		return nil, nil, err
	}
	user, err := s.resolver.Resolve(ctx, tenantID, key, identity, cfg)
	if err != nil {
		return nil, nil, err
	}
	session, err := s.createSession(ctx, tenantID, user.ID)
	if err != nil {
		return nil, nil, err
	}
	return user, session, nil
}

func (s *Service) createSession(ctx context.Context, tenantID, userID string) (*sso.Session, error) {
	if s.sessions == nil {
		return nil, errors.New("federation: SSO session store not configured")
	}
	policy := domain.DefaultTenantConfig().Auth
	if s.admission != nil {
		adm, err := s.admission.Admit(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		policy = adm.Config().Auth
	}
	if !policy.SSOEnabled {
		return nil, errors.New("federation: SSO is disabled for this tenant")
	}
	ttl := time.Duration(policy.SSOSessionTTL) * time.Second
	return s.sessions.Create(ctx, tenantID, userID, ttl)
}

// Metadata 返回指定 SAML Provider 的 SP 元数据。
func (s *Service) Metadata(ctx context.Context, tenantID, key string) ([]byte, error) {
	provider, err := s.providers.Get(ctx, tenantID, key)
	if err != nil {
		return nil, err
	}
	if provider.Type != "saml" {
		return nil, errors.New("federation: provider is not SAML")
	}
	sp, ok := s.adapters["saml"].(*SAMLProvider)
	if !ok {
		return nil, errors.New("federation: SAML adapter not configured")
	}
	cfg, err := domain.ParseIdPConfig(provider.Config)
	if err != nil {
		return nil, err
	}
	return sp.MetadataXML(provider, cfg)
}

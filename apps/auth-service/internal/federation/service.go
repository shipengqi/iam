package federation

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/packages/go/domain"
	fedbinding "github.com/iam-platform/iam/packages/go/platform/federation"
	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

const DefaultStateTTL = 5 * time.Minute

type Service struct {
	providers  ProviderStore
	states     StateStore
	resolver   UserResolver
	sources    SourceResolver
	sessionIss *sessionissue.Issuer
	issuer     string
	adapters   map[string]Provider
	// secureCookie 是部署级 HTTPS 判定；未注入时只信 r.TLS。
	secureCookie func(*http.Request) bool
}

// SetSecureCookiePolicy 注入部署级 HTTPS 判定。
func (s *Service) SetSecureCookiePolicy(fn func(*http.Request) bool) {
	if fn != nil {
		s.secureCookie = fn
	}
}

func (s *Service) cookieSecure(req *http.Request) bool {
	if s.secureCookie == nil {
		return httpmiddleware.SecureFromRequest(req)
	}
	return s.secureCookie(req)
}

func NewService(providers ProviderStore, states StateStore, resolver UserResolver, sessionIss *sessionissue.Issuer, issuer string, samlProvider *SAMLProvider) *Service {
	if sessionIss == nil {
		// 装配错误必须在启动期炸掉：旧实现只在请求期返回一条裸 error，被路由折成 500。
		panic("federation: session issuer is required")
	}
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
	service := &Service{
		providers: providers, states: states, resolver: resolver,
		sessionIss: sessionIss,
		issuer:     strings.TrimSuffix(issuer, "/"), adapters: adapters,
	}
	if sourceAware, ok := resolver.(SourceResolver); ok {
		service.sources = sourceAware
	}
	return service
}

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
	// 与 Callback / PasswordLogin 同一顺序：准入先于任何 IdP 查询与 state 写入，
	// 跨区或不可用租户不会拿到可用于发起外部认证的跳转信息。
	admitted, err := s.sessionIss.Admit(ctx, tenantID)
	if err != nil {
		return BeginResult{}, err
	}
	if err := requireSession(admitted); err != nil {
		return BeginResult{}, err
	}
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
	stateData := StateData{ProviderKey: key, ReturnURL: safeURL, Purpose: "login", StateID: state}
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
// 准入在触碰 state 之前完成：跨区/不可用租户不会消费掉 state（与其它登录入口同一顺序）。
func (s *Service) Callback(ctx context.Context, tenantID, key, state string, req *http.Request) (*domain.User, sessionissue.Issued, string, error) {
	ticket, err := s.sessionIss.Admit(ctx, tenantID)
	if err != nil {
		return nil, sessionissue.Issued{}, "", err
	}
	if err := requireSession(ticket); err != nil {
		return nil, sessionissue.Issued{}, "", err
	}
	stateData, err := s.states.Take(ctx, tenantID, state)
	if err != nil {
		return nil, sessionissue.Issued{}, "", err
	}
	if stateData.ProviderKey != key || stateData.Purpose != "login" {
		return nil, sessionissue.Issued{}, "", ErrStateInvalid
	}
	provider, err := s.providers.Get(ctx, tenantID, key)
	if err != nil {
		return nil, sessionissue.Issued{}, "", err
	}
	adapter, ok := s.adapters[provider.Type]
	if !ok {
		return nil, sessionissue.Issued{}, "", fmt.Errorf("federation: unsupported provider type %q", provider.Type)
	}
	cfg, err := domain.ParseIdPConfig(provider.Config)
	if err != nil {
		return nil, sessionissue.Issued{}, "", err
	}
	callbackURL := s.callbackURL(key)
	if provider.Type == "cas" {
		callbackURL += "?state=" + url.QueryEscape(state)
	}
	identity, err := adapter.Authenticate(ctx, provider, cfg, callbackURL, req, stateData)
	if err != nil {
		return nil, sessionissue.Issued{}, "", err
	}
	user, err := s.resolveUser(ctx, tenantID, key, provider.Type, identity, cfg, stateData)
	if err != nil {
		return nil, sessionissue.Issued{}, "", err
	}
	issued, err := s.sessionIss.Issue(ctx, ticket, federatedContext(tenantID, user), s.cookieSecure(req))
	if err != nil {
		return nil, sessionissue.Issued{}, "", err
	}
	return user, issued, stateData.ReturnURL, nil
}

// PasswordLogin 用于 LDAP 这类直接提交凭据的 IdP。
func (s *Service) PasswordLogin(ctx context.Context, tenantID, key string, req *http.Request) (*domain.User, sessionissue.Issued, error) {
	ticket, err := s.sessionIss.Admit(ctx, tenantID)
	if err != nil {
		return nil, sessionissue.Issued{}, err
	}
	if err := requireSession(ticket); err != nil {
		return nil, sessionissue.Issued{}, err
	}
	provider, err := s.providers.Get(ctx, tenantID, key)
	if err != nil {
		return nil, sessionissue.Issued{}, err
	}
	if provider.Type != "ldap" {
		return nil, sessionissue.Issued{}, errors.New("federation: provider does not accept password login")
	}
	adapter, ok := s.adapters["ldap"]
	if !ok {
		return nil, sessionissue.Issued{}, errors.New("federation: ldap adapter not configured")
	}
	cfg, err := domain.ParseIdPConfig(provider.Config)
	if err != nil {
		return nil, sessionissue.Issued{}, err
	}
	identity, err := adapter.Authenticate(ctx, provider, cfg, "", req, StateData{})
	if err != nil {
		return nil, sessionissue.Issued{}, err
	}
	user, err := s.resolveUser(ctx, tenantID, key, provider.Type, identity, cfg, StateData{})
	if err != nil {
		return nil, sessionissue.Issued{}, err
	}
	issued, err := s.sessionIss.Issue(ctx, ticket, federatedContext(tenantID, user), s.cookieSecure(req))
	if err != nil {
		return nil, sessionissue.Issued{}, err
	}
	return user, issued, nil
}

// resolveUser 把来源类型交给权威绑定仓储；旧 resolver 供单元测试 seam 保留。
func (s *Service) resolveUser(ctx context.Context, tenantID, providerKey, providerType string, ident *domain.FederatedIdentity, cfg domain.IdPConfig, state StateData) (*domain.User, error) {
	if s.sources != nil {
		return s.sources.ResolveSource(ctx, tenantID, providerKey, providerType, ident, cfg, state)
	}
	if s.resolver == nil {
		return nil, errors.New("federation: user resolver not configured")
	}
	return s.resolver.Resolve(ctx, tenantID, providerKey, ident, cfg)
}

func validateLinkPrincipal(p LinkPrincipal) error {
	if p.UserID == "" {
		return fedbinding.ErrReauthenticationRequired
	}
	// 自助绑定始终要求近期真实认证；证据判定与 Bind/Unbind 共用同一模块。
	return fedbinding.RequireRecentAuth(fedbinding.Evidence{
		CredentialVersion: p.CredentialVersion, AuthTime: p.AuthTime,
		Methods: p.Methods, RequireRecentAuth: true,
	})
}

// BeginLink 启动自助绑定：先由服务端解析已验证的本地会话，再把该主体快照
// 写进一次性 state。调用方不能通过请求参数指定要绑定的账号。
func (s *Service) BeginLink(ctx context.Context, tenantID, key, returnTo string, principal LinkPrincipal) (BeginResult, error) {
	if err := validateLinkPrincipal(principal); err != nil {
		return BeginResult{}, err
	}
	ticket, err := s.sessionIss.Admit(ctx, tenantID)
	if err != nil {
		return BeginResult{}, err
	}
	if err := requireSession(ticket); err != nil {
		return BeginResult{}, err
	}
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
	stateData := StateData{
		ProviderKey: key, ReturnURL: safeURL, Purpose: "link",
		StateID: state, LinkPrincipal: principal,
	}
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

// LinkCallback 只在外部身份独立认证成功后写入绑定，不签发会话。
// 登录 state 与绑定 state 不通用，避免一次外部登录被当成绑定授权。
func (s *Service) LinkCallback(ctx context.Context, tenantID, key, state string, req *http.Request) (*domain.User, string, error) {
	ticket, err := s.sessionIss.Admit(ctx, tenantID)
	if err != nil {
		return nil, "", err
	}
	if err := requireSession(ticket); err != nil {
		return nil, "", err
	}
	stateData, err := s.states.Take(ctx, tenantID, state)
	if err != nil {
		return nil, "", err
	}
	if stateData.ProviderKey != key || stateData.Purpose != "link" {
		return nil, "", ErrStateInvalid
	}
	principal := stateData.LinkPrincipal
	if err := validateLinkPrincipal(principal); err != nil {
		return nil, "", err
	}
	provider, err := s.providers.Get(ctx, tenantID, key)
	if err != nil {
		return nil, "", err
	}
	adapter, ok := s.adapters[provider.Type]
	if !ok {
		return nil, "", fmt.Errorf("federation: unsupported provider type %q", provider.Type)
	}
	cfg, err := domain.ParseIdPConfig(provider.Config)
	if err != nil {
		return nil, "", err
	}
	callbackURL := s.callbackURL(key)
	if provider.Type == "cas" {
		callbackURL += "?state=" + url.QueryEscape(state)
	}
	identity, err := adapter.Authenticate(ctx, provider, cfg, callbackURL, req, stateData)
	if err != nil {
		return nil, "", err
	}
	if s.sources == nil {
		return nil, "", response.NewAPIError(response.CodeStateUnavailable, "identity binding store is not configured", nil)
	}
	if err := s.sources.BindSource(ctx, tenantID, principal.UserID, key, provider.Type, identity, cfg, stateData, principal); err != nil {
		return nil, "", err
	}
	return &domain.User{ID: principal.UserID}, stateData.ReturnURL, nil
}

// Unlink 撤销当前账号在该来源上的绑定；仓储保留最后一种登录方式。
func (s *Service) Unlink(ctx context.Context, tenantID, key string, principal LinkPrincipal) error {
	if err := validateLinkPrincipal(principal); err != nil {
		return err
	}
	if s.sources == nil {
		return response.NewAPIError(response.CodeStateUnavailable, "identity binding store is not configured", nil)
	}
	provider, err := s.providers.Get(ctx, tenantID, key)
	if err != nil {
		return err
	}
	cfg, err := domain.ParseIdPConfig(provider.Config)
	if err != nil {
		return err
	}
	namespace, err := fedbinding.Namespace(provider.Type, cfg)
	if err != nil {
		return err
	}
	return s.sources.UnbindSource(ctx, tenantID, principal.UserID, key, namespace, principal)
}

// requireSession 在触碰外部 IdP 之前早失败：联邦登录只交付可复用会话，
// 关闭 SSO 的租户没有可交付目标，不应把用户送到外部提供方再失败。
func requireSession(ticket sessionissue.Ticket) error {
	if ticket.SSOEnabled() {
		return nil
	}
	return response.NewAPIError(response.CodeForbidden, "SSO is disabled for this tenant", nil)
}

// federatedContext 把外部 IdP 的成功认证记为单因子证据。
//
// 外部保证映射默认关闭（ADR-0010）：身份来自联邦或 LDAP 不自动证明本地 MFA，
// 因此这里不写 otp/webauthn，也不设置 UserVerified。C4 的受控映射另行提升。
func federatedContext(tenantID string, user *domain.User) authn.Context {
	return authn.NewContext(tenantID, user.ID, user.CredentialVersion, time.Now().UTC(), authn.MethodFederated)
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

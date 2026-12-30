package federation

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	fedbinding "github.com/iam-platform/iam/packages/go/platform/federation"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

const DefaultStateTTL = 5 * time.Minute

type Service struct {
	completion    *authcompletion.Module
	providers     ProviderStore
	states        StateStore
	resolver      UserResolver
	sources       SourceResolver
	sloSubjects   SLOSubjectResolver
	sloRevocation platformcred.SubjectRevocation
	sessionIss    *sessionissue.Issuer
	issuer        string
	// pagesBase 是托管登录页（pages-web）的可信部署基址。前后端分域部署时，
	// 浏览器回调后必须回到 pages 域继续授权，而不是落在 auth 域的相对路径上。
	pagesBase *url.URL
	adapters  map[string]Provider
}

// Option 注入可选能力；缺失时相关入口 fail-closed，不会静默跳过安全步骤。
type Option func(*Service)

// WithPagesBaseURL 声明托管登录页的可信基址，使绝对 return_to 只允许回到
// 部署配置的 pages 源（以及原有的 AUTH_ISSUER 源）。非法或空值不生效，
// 对应回跳会按开放重定向被拒绝。
func WithPagesBaseURL(raw string) Option {
	return func(s *Service) {
		if s == nil {
			return
		}
		if base, ok := parsePagesBase(raw); ok {
			s.pagesBase = base
		}
	}
}

func parsePagesBase(raw string) (*url.URL, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil || u.Host == "" {
		return nil, false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, false
	}
	return &url.URL{
		Scheme: scheme,
		Host:   strings.ToLower(u.Host),
		Path:   strings.TrimRight(u.Path, "/"),
	}, true
}

// WithSLORevocation 注入 IdP 发起 SAML 单点登出的权威撤销 seam。
// 未注入时 LogoutRequest 返回 503，不允许只清 Cookie 就当作已登出。
func WithSLORevocation(revocation platformcred.SubjectRevocation) Option {
	return func(s *Service) {
		if s != nil {
			s.sloRevocation = revocation
		}
	}
}

func NewService(providers ProviderStore, states StateStore, resolver UserResolver, sessionIss *sessionissue.Issuer, issuer string, samlProvider *SAMLProvider, completion *authcompletion.Module, opts ...Option) *Service {
	if sessionIss == nil || completion == nil {
		// 装配错误必须在启动期炸掉：旧实现只在请求期返回一条裸 error，被路由折成 500。
		panic("federation: session issuer is required")
	}
	adapters := map[string]Provider{
		"oidc":       newOIDCProvider(),
		"github":     GitHubProvider{},
		"cas":        CASProvider{},
		"ldap":       LDAPProvider{},
		"wechat_mp":  WeChatMPProvider{},
		"wechat_web": WeChatWebProvider{},
		"alipay":     AlipayProvider{},
	}
	if samlProvider != nil {
		// SP 基址必须来自本部署 issuer：租户未显式配置 base_url 时不再回落到
		// localhost，否则元数据与 ACS 会发布成开发机地址（AUTH-32）。
		samlProvider.issuer = strings.TrimSuffix(issuer, "/")
		adapters["saml"] = samlProvider
	}
	service := &Service{
		providers: providers, states: states, resolver: resolver,
		sessionIss: sessionIss, completion: completion,
		issuer: strings.TrimSuffix(issuer, "/"), adapters: adapters,
	}
	if sourceAware, ok := resolver.(SourceResolver); ok {
		service.sources = sourceAware
	}
	if lookup, ok := resolver.(SLOSubjectResolver); ok {
		service.sloSubjects = lookup
	}
	for _, opt := range opts {
		if opt != nil {
			opt(service)
		}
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
	ticket, err := s.sessionIss.Admit(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	tenantID = ticket.TenantID()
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
			info.LoginURL = fmt.Sprintf("/t/%s/api/v1/federation/%s/login?return_to=%%2F",
				url.PathEscape(tenantID), url.PathEscape(row.Key))
		}
		out = append(out, info)
	}
	return out, nil
}

// safeReturnURL 防止开放重定向：只接受站内相对路径、与 AUTH_ISSUER 同源的
// 绝对 URL，或与部署配置 PAGES_BASE_URL 同源（且位于其路径前缀下）的绝对 URL。
// 相对路径仍按 auth-service 源解析；pages-web 等分域托管页必须传绝对地址，
// 回跳时才不会落到 auth 域。
//
// 前缀判断不足以防住形如 "/\evil.com" 的输入：浏览器把反斜杠当作路径分隔符，
// 在 http.Redirect 之后会被解析成 "//evil.com"，最终跳到 https://evil.com。
// 因此相对路径一律走三重判定——原始串拒绝反斜杠与控制字符，url.Parse 后必须
// 没有 Scheme/Host，解码后的 Path 必须仍以单个 "/" 开头——最后按解析结果
// 重新拼 RequestURI，不把原始串直接透传给 Location。
//
// 校验失败一律返回 ErrReturnURLInvalid，由 handler 映射为 400：这是调用方
// 参数错误，不能被 fail-closed 兜底成 503。
func (s *Service) safeReturnURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "/", nil
	}
	if hasUnsafeURLChars(raw) {
		return "", ErrReturnURLInvalid
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", ErrReturnURLInvalid
	}
	if u.Scheme == "" && u.Host == "" {
		if !isSameOriginPath(u) {
			return "", ErrReturnURLInvalid
		}
		return u.RequestURI(), nil
	}
	if u.User != nil {
		return "", ErrReturnURLInvalid
	}
	if s.pagesBase != nil && sameOrigin(u, s.pagesBase) {
		if u.Path == "" {
			u.Path = "/"
		}
		// 同源绝对 URL 的 Path 也要过同一道判定："/%5Cevil" 这类编码在中间层
		// 被解码后同样会变成逃出当前源的 "//evil"。
		if !isSameOriginPath(u) || !underBasePath(u, s.pagesBase) {
			return "", ErrReturnURLInvalid
		}
		// 用部署配置的规范 scheme/host 重建，丢弃 fragment，避免透传输入里的
		// 主机大小写或 userinfo 等变体。
		return s.pagesBase.Scheme + "://" + s.pagesBase.Host + u.RequestURI(), nil
	}
	base, err := url.Parse(s.issuer)
	if err != nil {
		return "", err
	}
	if !sameOrigin(u, base) {
		return "", ErrReturnURLInvalid
	}
	if u.Path == "" {
		u.Path = "/"
	}
	// 同源绝对 URL 的 Path 也要过同一道判定："/%5Cevil" 这类编码在中间层
	// 被解码后同样会变成逃出当前源的 "//evil"。
	if !isSameOriginPath(u) {
		return "", ErrReturnURLInvalid
	}
	return u.RequestURI(), nil
}

func sameOrigin(u, base *url.URL) bool {
	return strings.EqualFold(u.Scheme, base.Scheme) && strings.EqualFold(u.Host, base.Host)
}

// underBasePath 要求 pages 回跳落在 PAGES_BASE_URL 的路径前缀内（反代子路径部署）。
func underBasePath(u, base *url.URL) bool {
	basePath := strings.TrimRight(base.Path, "/")
	if basePath == "" {
		return true
	}
	return u.Path == basePath || strings.HasPrefix(u.Path, basePath+"/")
}

// hasUnsafeURLChars 拒绝反斜杠与控制字符：前者会被浏览器归一成路径分隔符，
// 后者（含 CR/LF/TAB）在写 Location 头时会被静默丢弃或造成截断。
func hasUnsafeURLChars(raw string) bool {
	for _, r := range raw {
		if r == '\\' || r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// isSameOriginPath 校验解码后的 Path 不会逃出当前源：
// u.Path 是百分号解码后的结果，因此 "/%2F%2Fhost" 与 "/%5Chost" 这类
// 在中间层被再次解码的写法也会在这里被拦下。
func isSameOriginPath(u *url.URL) bool {
	if u.Opaque != "" || strings.ContainsRune(u.Path, '\\') {
		return false
	}
	return strings.HasPrefix(u.Path, "/") && !strings.HasPrefix(u.Path, "//")
}

func (s *Service) Begin(ctx context.Context, tenantID, key, returnTo string) (BeginResult, error) {
	_, resolved, err := s.resolve(ctx, tenantID, key)
	if err != nil {
		return BeginResult{}, err
	}
	return resolved.Begin(ctx, tenantID, PurposeLogin, returnTo, LinkPrincipal{})
}

// Callback 完成协议回调、身份解析与 SSO Session 创建。
// 准入在触碰 state 之前完成：resolve 是五个入口共同的唯一顺序实现。
// secure 是调用方（HTTP 层）按请求给出的 Cookie 安全判定；Service 不持有部署级策略。
func (s *Service) Callback(ctx context.Context, tenantID, key, state string, req *http.Request, secure bool) (*domain.User, sessionissue.Issued, string, error) {
	ticket, resolved, err := s.resolve(ctx, tenantID, key)
	if err != nil {
		return nil, sessionissue.Issued{}, "", err
	}
	stateData, identity, err := resolved.Authenticate(ctx, tenantID, state, req, PurposeLogin)
	if err != nil {
		return nil, sessionissue.Issued{}, "", err
	}
	return s.completeLogin(ctx, ticket, resolved, tenantID, key, stateData, identity, secure)
}

// SAMLCallback 处理单一 ACS 端点的 SAML 回调，按 RelayState 信封的 Purpose 分派
// 登录（签发 SSO Cookie）或自助绑定（只写绑定、不签发会话）。
func (s *Service) SAMLCallback(ctx context.Context, tenantID, key, state string, req *http.Request, secure bool) (*domain.User, *sessionissue.Issued, string, Purpose, error) {
	ticket, resolved, err := s.resolve(ctx, tenantID, key)
	if err != nil {
		return nil, nil, "", "", err
	}
	stateData, identity, err := resolved.AuthenticateAnyPurpose(ctx, tenantID, state, req)
	if err != nil {
		return nil, nil, "", "", err
	}
	if Purpose(stateData.Purpose) == PurposeLink {
		user, returnURL, err := s.completeLink(ctx, resolved, tenantID, key, stateData, identity)
		return user, nil, returnURL, PurposeLink, err
	}
	user, issued, returnURL, err := s.completeLogin(ctx, ticket, resolved, tenantID, key, stateData, identity, secure)
	if err != nil {
		return nil, nil, "", PurposeLogin, err
	}
	return user, &issued, returnURL, PurposeLogin, nil
}

func (s *Service) completeLogin(ctx context.Context, ticket sessionissue.Ticket, resolved *ResolvedProvider,
	tenantID, key string, stateData StateData, identity *domain.FederatedIdentity, secure bool) (*domain.User, sessionissue.Issued, string, error) {
	user, err := s.resolveUser(ctx, tenantID, key, resolved.provider.Type, identity, resolved.cfg, stateData)
	if err != nil {
		return nil, sessionissue.Issued{}, "", err
	}
	completed, err := s.completion.Finish(domain.WithTenant(ctx, tenantID), federatedContext(tenantID, user), nil)
	if err != nil {
		return nil, sessionissue.Issued{}, "", withContinuation(err, stateData.ReturnURL)
	}
	user = completed.User
	if err := s.completion.AuditLogin(domain.WithTenant(ctx, tenantID), completed.Context); err != nil {
		return nil, sessionissue.Issued{}, "", err
	}
	issueCtx := withFederationBinding(ctx, key, resolved.provider.Type, resolved.cfg, identity)
	issued, err := s.sessionIss.Issue(issueCtx, ticket, completed.Context, secure)
	if err != nil {
		return nil, sessionissue.Issued{}, "", err
	}
	return user, issued, stateData.ReturnURL, nil
}

// PasswordLogin 用于 LDAP 这类直接提交凭据的 IdP。
// secure 与 Callback 一样由调用方按请求传入。
func (s *Service) PasswordLogin(ctx context.Context, tenantID, key string, req *http.Request, secure bool) (*domain.User, sessionissue.Issued, error) {
	ticket, resolved, err := s.resolve(ctx, tenantID, key)
	if err != nil {
		return nil, sessionissue.Issued{}, err
	}
	identity, err := resolved.AuthenticateDirect(ctx, req)
	if err != nil {
		return nil, sessionissue.Issued{}, err
	}
	user, err := s.resolveUser(ctx, tenantID, key, resolved.provider.Type, identity, resolved.cfg, StateData{})
	if err != nil {
		return nil, sessionissue.Issued{}, err
	}
	completed, err := s.completion.Finish(domain.WithTenant(ctx, tenantID), federatedContext(tenantID, user), nil)
	if err != nil {
		return nil, sessionissue.Issued{}, err
	}
	user = completed.User
	if err := s.completion.AuditLogin(domain.WithTenant(ctx, tenantID), completed.Context); err != nil {
		return nil, sessionissue.Issued{}, err
	}
	issueCtx := withFederationBinding(ctx, key, resolved.provider.Type, resolved.cfg, identity)
	issued, err := s.sessionIss.Issue(issueCtx, ticket, completed.Context, secure)
	if err != nil {
		return nil, sessionissue.Issued{}, err
	}
	return user, issued, nil
}

// withFederationBinding 把本次外部认证的来源事实放进签发上下文，供会话记录
// 与后续 IdP 发起的单点登出精确匹配。来源命名空间推导失败时不附加绑定，
// 不影响既有登录（生产解析链路已先行校验同一来源）。
func withFederationBinding(ctx context.Context, providerKey, providerType string, cfg domain.IdPConfig, identity *domain.FederatedIdentity) context.Context {
	if identity == nil || strings.TrimSpace(identity.Subject) == "" {
		return ctx
	}
	namespace, err := fedbinding.Namespace(providerType, cfg)
	if err != nil {
		return ctx
	}
	return sso.WithFederationBinding(ctx, sso.FederationBinding{
		ProviderKey: providerKey, ProviderType: providerType, SourceNamespace: namespace,
		Subject: identity.Subject, SessionIndex: identity.SessionIndex,
	})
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

// validateLinkPolicy 按 C4 §3 复核自助绑定/解绑的主体证据：
//  1. 近期真实认证（5 分钟窗口与非空方法）；
//  2. 当前策略要求（如启用 MFA 后旧单因子会话不得继续绑定/解绑）；
//  3. 回调阶段若携带 SessionID，确认发起该绑定的 SSO 会话仍然存活。
func (s *Service) validateLinkPolicy(ctx context.Context, tenantID string, p LinkPrincipal, checkSession bool) error {
	if err := validateLinkPrincipal(p); err != nil {
		return err
	}
	subject := authn.Context{
		TenantID:          tenantID,
		UserID:            p.UserID,
		AuthTime:          p.AuthTime,
		Methods:           append([]string(nil), p.Methods...),
		UserVerified:      p.UserVerified,
		CredentialVersion: p.CredentialVersion,
	}
	res, err := s.completion.Reuse(domain.WithTenant(ctx, tenantID), subject)
	if err != nil {
		var apiErr *response.APIError
		if errors.As(err, &apiErr) && apiErr.Code == response.CodeStateUnavailable {
			return err
		}
		return fedbinding.ErrReauthenticationRequired
	}
	if !res.Decision.Complete() {
		return fedbinding.ErrReauthenticationRequired
	}
	if checkSession && p.SessionID != "" {
		active, err := s.sessionIss.HasActiveSession(ctx, tenantID, p.UserID, p.SessionID)
		if err != nil {
			return err
		}
		if !active {
			return fedbinding.ErrReauthenticationRequired
		}
	}
	return nil
}

// BeginLink 启动自助绑定：先由服务端解析已验证的本地会话，再把该主体快照
// 写进一次性 state。调用方不能通过请求参数指定要绑定的账号。
func (s *Service) BeginLink(ctx context.Context, tenantID, key, returnTo string, principal LinkPrincipal) (BeginResult, error) {
	_, resolved, err := s.resolve(ctx, tenantID, key)
	if err != nil {
		return BeginResult{}, err
	}
	if err := s.validateLinkPolicy(ctx, tenantID, principal, false); err != nil {
		return BeginResult{}, err
	}
	return resolved.Begin(ctx, tenantID, PurposeLink, returnTo, principal)
}

// LinkCallback 只在外部身份独立认证成功后写入绑定，不签发会话。
// 登录 state 与绑定 state 不通用，避免一次外部登录被当成绑定授权。
func (s *Service) LinkCallback(ctx context.Context, tenantID, key, state string, req *http.Request) (*domain.User, string, error) {
	_, resolved, err := s.resolve(ctx, tenantID, key)
	if err != nil {
		return nil, "", err
	}
	stateData, identity, err := resolved.Authenticate(ctx, tenantID, state, req, PurposeLink)
	if err != nil {
		return nil, "", err
	}
	return s.completeLink(ctx, resolved, tenantID, key, stateData, identity)
}

func (s *Service) completeLink(ctx context.Context, resolved *ResolvedProvider,
	tenantID, key string, stateData StateData, identity *domain.FederatedIdentity) (*domain.User, string, error) {
	if s.sources == nil {
		return nil, "", response.NewAPIError(response.CodeStateUnavailable, "identity binding store is not configured", nil)
	}
	principal := stateData.LinkPrincipal
	if err := s.validateLinkPolicy(ctx, tenantID, principal, true); err != nil {
		return nil, "", err
	}
	if err := s.sources.BindSource(ctx, tenantID, principal.UserID, key, resolved.provider.Type, identity, resolved.cfg, stateData, principal); err != nil {
		return nil, "", err
	}
	return &domain.User{ID: principal.UserID}, stateData.ReturnURL, nil
}

// Unlink 撤销当前账号在该来源上的绑定；仓储保留最后一种登录方式。
func (s *Service) Unlink(ctx context.Context, tenantID, key string, principal LinkPrincipal) error {
	if _, err := s.sessionIss.Admit(ctx, tenantID); err != nil {
		return err
	}
	if err := s.validateLinkPolicy(ctx, tenantID, principal, false); err != nil {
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

// SAMLSLO 处理 IdP 发起的 SAML LogoutRequest 或回调的 LogoutResponse。
func (s *Service) SAMLSLO(ctx context.Context, tenantID, key string, req *http.Request) (SLOResult, error) {
	if _, err := s.sessionIss.Admit(ctx, tenantID); err != nil {
		return SLOResult{}, err
	}
	provider, err := s.providers.Get(ctx, tenantID, key)
	if err != nil {
		return SLOResult{}, err
	}
	if provider.Type != "saml" {
		return SLOResult{}, ErrProviderNotFound
	}
	cfg, err := domain.ParseIdPConfig(provider.Config)
	if err != nil {
		return SLOResult{}, err
	}
	samlProvider, ok := s.adapters["saml"].(*SAMLProvider)
	if !ok {
		return SLOResult{}, ErrProviderNotFound
	}
	res, err := samlProvider.HandleSLO(provider, cfg, req)
	if err != nil || !res.IsRequest {
		return res, err
	}
	return s.revokeSAMLSessions(ctx, tenantID, key, provider, cfg, res)
}

// revokeSAMLSessions 把已验证 LogoutRequest 的 NameID/SessionIndex 映射到
// 本地会话并执行权威撤销：
//   - 绑定键仍是 (tenant, provider, source_namespace, subject)，不跨租户、不按邮箱；
//   - 只撤销由该 SAML 身份建立的会话；带 SessionIndex 时只匹配对应索引，
//     不带时撤销该身份在本租户的全部会话（多设备）；
//   - 撤销失败（含存储/Redis 故障）立即上抛 503，绝不先响应成功或只清 Cookie；
//   - 未知 subject 或已无匹配会话按幂等成功处理（没有需要撤销的权威状态）。
func (s *Service) revokeSAMLSessions(ctx context.Context, tenantID, key string,
	provider *domain.IdentityProvider, cfg domain.IdPConfig, res SLOResult) (SLOResult, error) {
	if s.sloRevocation == nil || s.sloSubjects == nil {
		return SLOResult{}, response.NewAPIError(response.CodeStateUnavailable,
			"SAML single logout revocation is not configured", nil)
	}
	user, err := s.sloSubjects.LookupSubject(ctx, tenantID, key, provider.Type, res.Subject, cfg)
	if err != nil {
		if errors.Is(err, fedbinding.ErrIdentityNotFound) || errors.Is(err, fedbinding.ErrAccountNotActive) {
			return res, nil
		}
		return SLOResult{}, err
	}
	namespace, err := fedbinding.Namespace(provider.Type, cfg)
	if err != nil {
		return SLOResult{}, err
	}
	sessions, err := s.sessionIss.ListUserSessions(ctx, tenantID, user.ID)
	if err != nil {
		return SLOResult{}, err
	}
	indexes := make(map[string]bool, len(res.SessionIndexes))
	for _, index := range res.SessionIndexes {
		indexes[index] = true
	}
	revoked := make([]string, 0, len(sessions))
	for _, sess := range sessions {
		if !sloSessionMatches(sess.Federation, key, namespace, res.Subject, indexes) {
			continue
		}
		if err := s.sloRevocation.Revoke(ctx, platformcred.Scope{
			TenantID: tenantID, UserID: user.ID, SessionID: sess.Handle,
			Target: platformcred.TargetSession, Reason: platformcred.ReasonLogout,
		}); err != nil {
			return SLOResult{}, err
		}
		revoked = append(revoked, sess.Handle)
	}
	res.UserID = user.ID
	res.RevokedSessions = revoked
	return res, nil
}

// sloSessionMatches 只匹配同一租户内由该 SAML 身份建立的会话。
// SessionIndex 为空表示 IdP 请求注销该主体在本 IdP 的全部会话；
// 指定了 SessionIndex 时只匹配携带该索引的会话。
func sloSessionMatches(binding *sso.FederationBinding, providerKey, namespace, subject string, indexes map[string]bool) bool {
	if binding == nil {
		return false
	}
	if binding.ProviderKey != providerKey || binding.SourceNamespace != namespace || binding.Subject != subject {
		return false
	}
	if len(indexes) > 0 {
		return indexes[binding.SessionIndex]
	}
	return true
}

// Metadata 返回指定 SAML Provider 的 SP 元数据。
func (s *Service) Metadata(ctx context.Context, tenantID, key string) ([]byte, error) {
	if _, err := s.sessionIss.Admit(ctx, tenantID); err != nil {
		return nil, err
	}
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

// Only a validated state supplies continuation; it is data on a denied response,
// never a cookie or an automatic redirect before authentication is complete.
func withContinuation(err error, returnURL string) error {
	var api *response.APIError
	if !errors.As(err, &api) {
		return err
	}
	details, ok := api.Details.(map[string]any)
	if !ok || details["reauthentication_required"] != true {
		return err
	}
	next := *api
	copied := make(map[string]any, len(details)+1)
	for key, value := range details {
		copied[key] = value
	}
	copied["return_to"] = returnURL
	next.Details = copied
	return &next
}

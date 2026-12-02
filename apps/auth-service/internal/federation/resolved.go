package federation

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/packages/go/domain"
)

// Purpose 是一次联邦交互的意图，也是 state 信封的类型。
// login 与 link 的 state 不可交叉消费（ADR-0010）。
type Purpose string

const (
	PurposeLogin Purpose = "login"
	PurposeLink  Purpose = "link"
)

// ResolvedProvider 是一个已解析的身份源：provider 行、适配器、配置、state
// 信封与回调 URL 都归它所有。五个联邦入口只声明 purpose 并交付结果，
// 不再各自重述「查 provider → 选 adapter → 解析配置 → 拼回调 URL → 写 state」。
type ResolvedProvider struct {
	service      *Service
	ticket       sessionissue.Ticket
	key          string
	provider     *domain.IdentityProvider
	adapter      Provider
	cfg          domain.IdPConfig
	callbackBase string
}

// resolve 把准入放在所有 provider 读取与 state 操作之前（ADR-0004）：
// 被拒绝的租户拿不到可用于发起外部认证的跳转信息，也不会消费 state。
func (s *Service) resolve(ctx context.Context, tenantID, key string) (sessionissue.Ticket, *ResolvedProvider, error) {
	ticket, err := s.sessionIss.Admit(ctx, tenantID)
	if err != nil {
		return sessionissue.Ticket{}, nil, err
	}
	if err := requireSession(ticket); err != nil {
		return sessionissue.Ticket{}, nil, err
	}
	provider, err := s.providers.Get(ctx, tenantID, key)
	if err != nil {
		return sessionissue.Ticket{}, nil, err
	}
	adapter, ok := s.adapters[provider.Type]
	if !ok {
		return sessionissue.Ticket{}, nil, fmt.Errorf("federation: unsupported provider type %q", provider.Type)
	}
	cfg, err := domain.ParseIdPConfig(provider.Config)
	if err != nil {
		return sessionissue.Ticket{}, nil, err
	}
	base := s.issuer + "/api/v1/federation/" + url.PathEscape(key) + "/callback"
	return ticket, &ResolvedProvider{
		service: s, ticket: ticket, key: key, provider: provider,
		adapter: adapter, cfg: cfg, callbackBase: base,
	}, nil
}

// CallbackURL 委托给适配器：CAS 的 ?state= quirk 只存在于适配器中。
func (p *ResolvedProvider) CallbackURL(state string) string {
	return p.adapter.CallbackURL(p.callbackBase, state)
}

// Begin 生成 purpose 对应的 state 信封，调用适配器发起外部认证，
// 最后才把一次性 state 写入权威存储。
func (p *ResolvedProvider) Begin(ctx context.Context, tenantID string, purpose Purpose, returnTo string, principal LinkPrincipal) (BeginResult, error) {
	safeURL, err := p.service.safeReturnURL(returnTo)
	if err != nil {
		return BeginResult{}, err
	}
	state := randomToken(32)
	stateData := StateData{
		ProviderKey: p.key, ReturnURL: safeURL, Purpose: string(purpose), StateID: state,
	}
	// 绑定主体只写进 link 信封；login 信封永远不带主体，避免登录态被当授权。
	if purpose == PurposeLink {
		stateData.LinkPrincipal = principal
	}
	result, err := p.adapter.Begin(ctx, p.provider, p.cfg, p.CallbackURL(state), state, &stateData)
	if err != nil {
		return BeginResult{}, err
	}
	if err := p.service.states.Save(ctx, tenantID, state, stateData, DefaultStateTTL); err != nil {
		return BeginResult{}, err
	}
	if result.FormFields == nil {
		result.FormFields = map[string]string{}
	}
	result.FormFields["state"] = state
	return result, nil
}

// Authenticate 消费一次性 state，按 purpose 校验信封，再由适配器完成协议认证。
func (p *ResolvedProvider) Authenticate(ctx context.Context, tenantID, state string, req *http.Request, purpose Purpose) (StateData, *domain.FederatedIdentity, error) {
	stateData, err := p.service.states.Take(ctx, tenantID, state)
	if err != nil {
		return StateData{}, nil, err
	}
	if stateData.ProviderKey != p.key || stateData.Purpose != string(purpose) {
		return StateData{}, nil, ErrStateInvalid
	}
	if purpose == PurposeLink {
		if err := validateLinkPrincipal(stateData.LinkPrincipal); err != nil {
			return StateData{}, nil, err
		}
	}
	identity, err := p.adapter.Authenticate(ctx, p.provider, p.cfg, p.CallbackURL(state), req, stateData)
	if err != nil {
		return StateData{}, nil, err
	}
	return stateData, identity, nil
}

// AuthenticateDirect 用于不接受 state 信封的直接凭据 IdP（当前为 LDAP）。
// 它同样由已解析的适配器执行，调用方只决定「这是密码登录」。
func (p *ResolvedProvider) AuthenticateDirect(ctx context.Context, req *http.Request) (*domain.FederatedIdentity, error) {
	if p.provider.Type != "ldap" {
		return nil, errors.New("federation: provider does not accept password login")
	}
	return p.adapter.Authenticate(ctx, p.provider, p.cfg, "", req, StateData{})
}

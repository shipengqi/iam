// Package oauthauthorization owns the OAuth2 authorization protocol independently of HTTP.
package oauthauthorization

import (
	"context"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/consent"
	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/parstore"
	"github.com/iam-platform/iam/apps/auth-service/internal/scopecheck"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/pagelinks"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type PermissionReader interface {
	PermissionsFor(context.Context, string, string) ([]string, error)
}
type Deps struct {
	// Now supplies the authorization clock; nil uses time.Now.
	Now            func() time.Time
	Flow           *oidc.Flow
	Clients        oidc.ClientReader
	Admission      tenantadmission.TenantAdmission
	Completion     *authcompletion.Module
	Sessions       sso.Store
	Transactions   authtxn.Store
	SessionClients sso.ClientIndex
	Consents       *consent.Service
	Pushed         parstore.Store
	Permissions    PermissionReader
	ConsentBase    string
}
type Module struct {
	now            func() time.Time
	flow           *oidc.Flow
	clients        oidc.ClientReader
	admission      tenantadmission.TenantAdmission
	completion     *authcompletion.Module
	sessions       sso.Store
	transactions   authtxn.Store
	sessionClients sso.ClientIndex
	consents       *consent.Service
	pushed         parstore.Store
	permissions    PermissionReader
	consentBase    string
}

func New(d Deps) *Module {
	if d.Flow == nil || d.Clients == nil || d.Admission == nil || d.Completion == nil || d.Sessions == nil || d.SessionClients == nil || d.Consents == nil || d.Pushed == nil || d.Permissions == nil {
		panic("oauthauthorization: incomplete dependencies")
	}
	now := d.Now
	if now == nil {
		now = time.Now
	}
	return &Module{
		now:            now,
		flow:           d.Flow,
		clients:        d.Clients,
		admission:      d.Admission,
		completion:     d.Completion,
		sessions:       d.Sessions,
		transactions:   d.Transactions,
		sessionClients: d.SessionClients,
		consents:       d.Consents,
		pushed:         d.Pushed,
		permissions:    d.Permissions,
		consentBase:    d.ConsentBase,
	}
}

type AuthorizationInput struct {
	Params                 url.Values
	TenantID, SessionToken string
}
type Result struct{ RedirectURL string }

func (r *Module) policy(ctx context.Context, tenant string) (domain.AuthPolicy, error) {
	adm, err := r.admission.Admit(ctx, tenant)
	if err != nil {
		return domain.AuthPolicy{}, err
	}
	return adm.Config().Auth, nil
}
func callbackError(req oidc.AuthRequest, err error) (Result, error) {
	var oauth *oidc.OAuthError
	if errors.As(err, &oauth) && oauth.Status < 500 {
		target, e := oidc.CallbackURL(req.RedirectURI, url.Values{"error": {oauth.Code}, "error_description": {oauth.Description}, "state": {req.State}})
		return Result{RedirectURL: target}, e
	}
	return Result{}, err
}
func sliceContains(xs []string, value string) bool {
	for _, x := range xs {
		if x == value {
			return true
		}
	}
	return false
}

// session is the only lookup for authorization and consent. Touch never changes auth_time.
func (r *Module) session(ctx context.Context, tenant, token, user string, ttl time.Duration, strict bool) (*sso.Session, error) {
	if token == "" {
		return nil, nil
	}
	sess, err := r.sessions.Get(ctx, tenant, token)
	if errors.Is(err, sso.ErrNoSession) {
		return nil, nil
	}
	if err != nil {
		return nil, response.NewAPIError(response.CodeStateUnavailable, "SSO session store is temporarily unavailable", nil)
	}
	if sess == nil || sess.TenantID != tenant || user != "" && sess.UserID != user {
		if strict {
			return nil, response.NewAPIError(response.CodeUnauthorized, "SSO session does not belong to this authorization", nil)
		}
		return nil, nil
	}
	if ttl > 0 {
		err = r.sessions.Touch(ctx, tenant, token, ttl)
		if errors.Is(err, sso.ErrNoSession) {
			return nil, nil
		}
		if err != nil {
			return nil, response.NewAPIError(response.CodeStateUnavailable, "SSO session store is temporarily unavailable", nil)
		}
	}
	return sess, nil
}
func (r *Module) Authorize(base context.Context, in AuthorizationInput) (Result, error) {
	q := in.Params
	for key, values := range q {
		if len(values) != 1 {
			return Result{}, oidc.ProtocolError("invalid_request", "duplicate "+key)
		}
	}
	tenantID := strings.TrimSpace(q.Get("tenant_id"))
	if tenantID == "" {
		tenantID = in.TenantID
	}
	// PAR 记录自带租户：根 issuer 上的 authorize 可以只带 request_uri。
	// 一次性消费发生在这里——request_uri 的重放不可能进入后续流程。
	requestURI := strings.TrimSpace(q.Get("request_uri"))
	var pushed parstore.Record
	if requestURI != "" {
		rec, err := r.pushed.Take(base, requestURI)
		if err != nil {
			if errors.Is(err, parstore.ErrInvalidRequestURI) {
				err = oidc.ProtocolError("invalid_request", "request_uri is unknown or expired")
			}
			return Result{}, err
		}
		pushed = rec
		if tenantID == "" {
			tenantID = rec.TenantID
		}
	}
	if tenantID == "" {
		return Result{}, oidc.ProtocolError("invalid_request", "tenant_id is required")
	}
	// /authorize 不经过 tenantMiddleware（租户来自 query），必须在此挂载请求级
	// memo：PAR 开关、ssoConfig / Login / Flow.Authorize 三处 Admit 与签发门禁
	// 共用同一请求上下文，底层权威查询每请求只做一次。
	ctx := credentialgate.WithMemo(tenantadmission.WithRequestMemo(
		domain.WithTenant(base, tenantID)))
	// PAR 开关属于租户策略，必须在读取授权参数之前确定：参数来自哪里决定了
	// 谁能改写这次授权请求。
	policy, err := r.policy(ctx, tenantID)
	if err != nil {
		return Result{}, err
	}
	if q, err = r.authorizeParams(q, pushed, requestURI, tenantID, policy); err != nil {
		return Result{}, err
	}
	clientID := q.Get("client_id")
	client, err := r.clients.GetByClientID(ctx, tenantID, clientID)
	if err != nil || client == nil {
		if err == nil || errors.Is(err, oidc.ErrClientNotFound) {
			err = oidc.ProtocolError("invalid_request", "client is not registered")
		}
		return Result{}, err
	}
	redirectURI := q.Get("redirect_uri")
	if !client.AllowsRedirect(redirectURI) {
		return Result{}, oidc.ProtocolError("invalid_request", "redirect_uri is not registered")
	}

	authReq := oidc.AuthRequest{
		ClientID: clientID, RedirectURI: redirectURI,
		ResponseType: q.Get("response_type"), Scope: q.Get("scope"),
		State: q.Get("state"), Nonce: q.Get("nonce"),
		CodeChallenge: q.Get("code_challenge"), CodeChallengeMethod: q.Get("code_challenge_method"), Resource: q.Get("resource"), TenantID: tenantID,
	}
	if authReq.Resource == "" {
		authReq.Resource = oidc.UserinfoAudience
	}
	redirectError := func(err error) (Result, error) { return callbackError(authReq, err) }
	if err := oidc.ValidateAuthorizationRequest(client, &authReq); err != nil {
		return redirectError(err)
	}
	// R-11：解析标准 step-up 参数；JAR 的 request 与 claims 参数仍不支持。
	// request_uri 已由 PAR 通道消费，不再出现在这里。
	for _, key := range []string{"request", "claims"} {
		if q.Has(key) {
			return redirectError(oidc.ProtocolError("invalid_request", key+" is not supported"))
		}
	}
	if q.Get("response_mode") != "" && q.Get("response_mode") != "query" {
		return redirectError(oidc.ProtocolError("invalid_request", "unsupported response_mode"))
	}
	stepUp, err := ParseStepUp(q)
	if err != nil {
		return redirectError(oidc.ProtocolError("invalid_request", "unsupported prompt/max_age/acr_values"))
	}

	var subject authn.Context
	var sessionHandle string
	freshAuth := false // 一次性授权事务（托管登录页刚认证）为真；复用 SSO 会话为假

	// 优先消费一次性授权事务（SSO 关闭时的唯一路径，也是 SSO 开启下 prompt=login 重认证的
	// 显式新鲜认证凭据）；若同时存在属于同一主体的 SSO 会话，则关联其公开句柄供登出撤销。
	if txnToken := strings.TrimSpace(q.Get("txn")); txnToken != "" {
		txnSubject, apiErr := r.takeTransaction(ctx, txnToken, authReq)
		if apiErr != nil {
			return Result{}, apiErr
		}
		subject = txnSubject
		freshAuth = true
	}

	if policy.SSOEnabled {
		sess, err := r.session(ctx, tenantID, in.SessionToken, subject.UserID, time.Duration(policy.SSOSessionTTL)*time.Second, false)
		if err != nil {
			return Result{}, err
		}
		if sess != nil {
			if subject.UserID == "" {
				subject = sess.AuthContext()
			}
			sessionHandle = sess.Handle
		}
	}

	if subject.UserID == "" {
		// 无有效会话/事务：不再从 URL query 读 identifier/password 做账密认证。
		// query 中的密码会落进访问日志、浏览器历史与 Referer；托管登录页负责建立
		// 会话（/api/v1/sso/login），本端点只接受 OIDC 标准参数 + 已登录会话。
		// prompt=none 与默认模式统一按 login_required 回跳，不暴露账密兜底。
		u, _ := oidc.CallbackURL(redirectURI, url.Values{"error": {"login_required"}, "state": {authReq.State}})
		return Result{RedirectURL: u}, nil
	}

	// R-11：OIDC 认证保证要求在当前事实上判定，不满足时回 login_required；
	// prompt=none 语义不变（无有效会话直接回 login_required）。
	if !stepUp.Satisfied(subject, freshAuth, r.now().UTC()) {
		u, _ := oidc.CallbackURL(redirectURI, url.Values{
			"error": {"login_required"}, "error_description": {"authentication requirements not satisfied"},
			"state": {authReq.State},
		})
		return Result{RedirectURL: u}, nil
	}

	// 当前策略判定：策略升级后旧的弱保证会话不得直接换码（N04/C04/C35）。
	decision, apiErr := r.decideSubject(ctx, subject)
	if apiErr != nil {
		return Result{}, apiErr
	}
	if !decision.Complete() {
		u, _ := oidc.CallbackURL(redirectURI, url.Values{
			"error": {"login_required"}, "error_description": {"additional authentication is required"},
			"state": {authReq.State},
		})
		return Result{RedirectURL: u}, nil
	}

	// consent 关卡（R-06/R-10）：租户要求同意且现有 grant 未覆盖本次 scope 时，
	// 把已认证主体与本次请求绑定进一次性事务，跳转托管同意页；不在 URL 里
	// 回传密码/凭据，也不跳过同意直接签码。
	if policy.ConsentRequired {
		active, err := r.consents.Active(ctx, tenantID, subject.UserID, clientID)
		if err != nil && !errors.Is(err, consent.ErrNoGrant) {
			return redirectError(response.NewAPIError(response.CodeStateUnavailable, "consent state unavailable", nil))
		}
		if !consent.Satisfied(active, authReq.Scope) {
			// OIDC Core §3.1.2.6：prompt=none 不得展示交互式同意页，必须直接回跳 consent_required。
			if stepUp.PromptNone {
				return redirectError(oidc.ProtocolError("consent_required", "end-user consent is required"))
			}
			if r.transactions == nil {
				return redirectError(response.NewAPIError(response.CodeStateUnavailable,
					"authorization transaction store is not configured", nil))
			}
			txnToken, err := r.transactions.Issue(ctx, authtxn.Transaction{
				Subject: subject, Requirements: authorizationRequirements(q), Fresh: freshAuth, SessionHandle: sessionHandle, ConsentPause: true,
				Binding: authtxn.Binding{
					ClientID: clientID, RedirectURI: redirectURI, ResponseType: authReq.ResponseType,
					Scope: authReq.Scope, State: authReq.State, Nonce: authReq.Nonce,
					CodeChallenge: authReq.CodeChallenge, CodeChallengeMethod: authReq.CodeChallengeMethod,
					Resource: authReq.Resource,
				},
			})
			if err != nil {
				return redirectError(err)
			}
			link, err := pagelinks.Resolve(r.consentBase, "/consent", tenantID, txnToken)
			if err != nil {
				return redirectError(response.NewAPIError(response.CodeStateUnavailable, "consent page unavailable", nil))
			}
			return Result{RedirectURL: link}, nil
		}
	}
	return r.completeAuthorization(ctx, authReq, subject, sessionHandle)
}
func (r *Module) completeAuthorization(ctx context.Context, authReq oidc.AuthRequest, subject authn.Context, sessionHandle string) (Result, error) {
	authReq.SessionID = sessionHandle // 让 token 继承会话句柄，登出时可按 sid 撤销
	authReq.Methods = subject.Methods
	authReq.UserVerified = subject.UserVerified
	authReq.AuthTime = subject.AuthTime
	authReq.CredentialVersion = subject.CredentialVersion
	// 交集签发：请求 scope 与主体实际权限码求交，OIDC 内建 scope 保留。
	// 查询失败必须 fail-closed（503），不能退化成「没有任何权限」而签出
	// 一个看起来正常的空 scope token。
	granted, err := r.permissions.PermissionsFor(ctx, authReq.TenantID, subject.UserID)
	if err != nil {
		return callbackError(authReq, err)
	}
	authReq.Scope = scopecheck.Narrow(authReq.Scope, func(code string) bool {
		return sliceContains(granted, code)
	})
	target, err := r.flow.Authorize(ctx, authReq, subject.UserID)
	if err != nil {
		return callbackError(authReq, err)
	}
	if sessionHandle != "" {
		if err := r.sessionClients.BindClient(context.WithoutCancel(ctx), authReq.TenantID, sessionHandle, authReq.ClientID); err != nil {
			slog.Warn("back-channel: bind session client failed", "error", err, "tenant", authReq.TenantID)
		}
	}
	return Result{RedirectURL: target}, nil
}

// takeTransaction 消费一次性授权事务，并校验它与本次授权请求逐项一致。
// 任何一项不一致都不得完成：否则同一事务可被改投其他客户端或回调。
func (r *Module) takeTransaction(ctx context.Context, token string, req oidc.AuthRequest) (authn.Context, error) {
	if r.transactions == nil {
		return authn.Context{}, response.NewAPIError(response.CodeStateUnavailable,
			"authorization transaction store is not configured", nil)
	}
	txn, err := r.transactions.Take(ctx, token)
	if err != nil {
		if errors.Is(err, authtxn.ErrInvalidTransaction) {
			return authn.Context{}, response.NewAPIError(response.CodeUnauthorized,
				"authorization transaction is invalid or expired", nil)
		}
		return authn.Context{}, err
	}
	if txn.ConsentPause {
		return authn.Context{}, response.NewAPIError(response.CodeUnauthorized, "consent transaction cannot be used as fresh authentication", nil)
	}
	bind := authtxn.Binding{
		ClientID: req.ClientID, RedirectURI: req.RedirectURI, ResponseType: req.ResponseType,
		Scope: req.Scope, State: req.State, Nonce: req.Nonce,
		CodeChallenge: req.CodeChallenge, CodeChallengeMethod: req.CodeChallengeMethod,
		Resource: req.Resource,
	}
	if txn.Subject.TenantID != req.TenantID || !txn.Binding.Matches(bind) {
		return authn.Context{}, response.NewAPIError(response.CodeUnauthorized,
			"authorization transaction does not match this request", nil)
	}
	return txn.Subject, nil
}

// decideSubject 按当前策略判定已复用主体的认证是否仍满足要求。
// 判定与账号有效性、凭据代际都交给 authcompletion，与首次登录共用一套规则。
func (r *Module) decideSubject(ctx context.Context, subject authn.Context) (authn.Decision, error) {
	result, err := r.completion.Reuse(ctx, subject)
	if err != nil {
		return authn.Decision{}, err
	}
	return result.Decision, nil
}

// ServiceScope uses the same authority as human authorization before issuing machine credentials.
func (r *Module) ServiceScope(ctx context.Context, tenant, user, requested string) (string, error) {
	granted, err := r.permissions.PermissionsFor(ctx, tenant, user)
	if err != nil {
		return "", err
	}
	scope := scopecheck.Narrow(requested, func(code string) bool { return sliceContains(granted, code) })
	if scopecheck.HasBusinessScope(requested) && !scopecheck.HasBusinessScope(scope) {
		return "", oidc.ProtocolError("invalid_scope", "service account has none of the requested scopes")
	}
	return scope, nil
}

package handler

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/consent"
	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
	"github.com/iam-platform/iam/apps/auth-service/internal/dpop"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/identity"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/parstore"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/scopecheck"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionmgmt"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/gdpr"
	"github.com/iam-platform/iam/packages/go/platform/pagelinks"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/terms"
)

// Client 是已注册应用的最小视图。
type Client = oidc.Client

// ClientReader 供 OIDC 端点校验 client_id 与 redirect_uri。
type ClientReader interface {
	GetByClientID(ctx context.Context, tenantID, clientID string) (*Client, error)
}

// PermissionReader 是 OAuth 授权面的唯一来源：主体实际拥有的权限码。
// 它与策略快照共用主库版本校验，角色撤销后下一次签发立即生效。
type PermissionReader interface {
	PermissionsFor(ctx context.Context, tenantID, subject string) ([]string, error)
}

// LogoutNotifier 是 E2 的 Back-Channel 通知 seam；实现负责签名、持久化与重试。
// IAM 本地撤销先完成，通知失败不会让已撤销的会话重新有效。
type LogoutNotifier interface {
	NotifySessionLogout(ctx context.Context, tenantID, userID, sessionID string, clients []*oidc.Client) error
}

// OIDCRouter 注册 OIDC Provider 端点。
type OIDCRouter struct {
	surface        *httpsurface.Surface
	flow           *oidc.Flow
	keys           *oidc.KeyManager
	clients        ClientReader
	auth           *usecase.AuthUsecase
	issuer         string
	sessions       sso.Store // 会话存储：SSO 会话与静默认证的唯一来源
	admission      tenantadmission.TenantAdmission
	revocation     platformcred.SubjectRevocation // C3 作废深模块：登出/revoke 端点唯一入口
	subject        *SubjectResolver               // 认证域统一主体解析
	sessionIss     *sessionissue.Issuer           // 会话签发唯一入口（准入 + SSO 开关 + Cookie）
	sessionClients sso.ClientIndex                // 记录会话实际使用过哪些 RP
	logoutNotifier LogoutNotifier                 // E2 Back-Channel 通知
	logoutModule   *logout                        // 登出顺序与范围的唯一实现
	sessionMgmt    *sessionmgmt.Service           // 会话/设备管理深模块
	limiter        *ratelimit.Limiter
	introspector   Introspector
	introspectAuth IntrospectAuthenticator
	consents       *consent.Service
	consentBase    string
	terms          *terms.Service
	gdpr           *gdpr.Service
	auditor        *notify.Auditor // F1：登录事实写入持久 outbox
	identity       *identity.Resolver
	recovery       RecoveryService
	dpopVerify     DPoPVerifier
	pushed         parstore.Store   // RFC 9126 PAR：request_uri 的唯一来源
	permissions    PermissionReader // scope 交集签发的权限码来源
}

// OIDCRouterDeps is the complete interface of the OIDC module. Every seam the
// endpoints read is supplied in one literal; there is no post-construction
// injection and no "unconfigured" downgrade path.
type OIDCRouterDeps struct {
	// Surface 是装配层构造的唯一 HTTP surface；OIDC 模块只把端点声明挂到它上面。
	Surface        *httpsurface.Surface
	Flow           *oidc.Flow
	Keys           *oidc.KeyManager
	Clients        ClientReader
	Auth           *usecase.AuthUsecase
	Issuer         string
	Admission      tenantadmission.TenantAdmission
	Limiter        *ratelimit.Limiter
	Auditor        *notify.Auditor
	Sessions       sso.Store
	SessionIss     *sessionissue.Issuer
	Revocation     platformcred.SubjectRevocation
	SessionClients sso.ClientIndex
	Backchannel    LogoutNotifier
	Introspector   Introspector
	IntrospectAuth IntrospectAuthenticator // introspect 调用方认证（RFC 7662）
	Consents       *consent.Service        // OAuth 授权同意记录（R-06/R-10）
	ConsentBase    string                  // 托管 consent 页根地址
	States         identity.StateReader
	Recovery       RecoveryService
	// DPoPVerify 校验 DPoP 证明；token 端点与 introspect 共用同一 seam。
	// 生产由 dpop.Verifier 实现；测试可注入确定性替身。nil 时不接受 DPoP 请求头。
	DPoPVerify DPoPVerifier
	Terms      *terms.Service
	GDPR       *gdpr.Service // R-26：用户数据导出与删除请求唯一入口
	// Pushed 是 PAR（RFC 9126）的 request_uri 存储；authorize 只按引用取回参数。
	Pushed parstore.Store
	// Permissions 是 scope 交集签发的权威权限码来源（policysnapshot 实现）。
	Permissions PermissionReader
}

// DPoPVerifier 是端点层对 DPoP 证明校验的最小依赖（纯校验，不写 token）。
type DPoPVerifier interface {
	Verify(ctx context.Context, proof, method, uri, accessToken string) (dpop.Proof, error)
}

// NewOIDCRouter constructs the whole module in one call.
func NewOIDCRouter(deps OIDCRouterDeps) *OIDCRouter {
	if deps.Limiter == nil || deps.Sessions == nil || deps.SessionIss == nil || deps.Revocation == nil ||
		deps.Introspector == nil || deps.IntrospectAuth == nil || deps.Consents == nil ||
		deps.Surface == nil || deps.Recovery == nil ||
		deps.Auditor == nil || deps.States == nil || deps.SessionClients == nil ||
		deps.Flow == nil || deps.Keys == nil || deps.Clients == nil || deps.Auth == nil ||
		deps.GDPR == nil || deps.Pushed == nil || deps.Permissions == nil {
		panic("handler: incomplete OIDC module dependencies")
	}
	sessions := deps.Sessions
	termsService := deps.Terms
	if termsService == nil {
		termsService = terms.New(terms.NewMemoryStore())
	}
	r := &OIDCRouter{
		surface: deps.Surface,
		flow:    deps.Flow, keys: deps.Keys, clients: deps.Clients,
		auth: deps.Auth, issuer: deps.Issuer,
		admission: tenantadmission.MustAdmission(deps.Admission),
		limiter:   deps.Limiter, auditor: deps.Auditor,
		sessions: sessions, sessionIss: deps.SessionIss, subject: NewSubjectResolver(sessions, deps.Keys),
		revocation:     deps.Revocation,
		sessionClients: deps.SessionClients, logoutNotifier: deps.Backchannel,
		introspector: deps.Introspector, introspectAuth: deps.IntrospectAuth, recovery: deps.Recovery,
		consents: deps.Consents, consentBase: deps.ConsentBase, dpopVerify: deps.DPoPVerify,
		terms: termsService, gdpr: deps.GDPR, pushed: deps.Pushed, permissions: deps.Permissions,
	}
	r.identity = identity.New(identity.Deps{
		Verifier: userinfoVerifier{keys: deps.Keys},
		States:   deps.States, Admission: deps.Admission,
	})
	// 会话管理深模块由已装配的会话存储与撤销 seam 构造；失败即 fail-closed，
	// 不把不完整模块放进生产路由。
	mgmt, err := sessionmgmt.New(sessionmgmt.Deps{Sessions: sessions, Revocations: deps.Revocation})
	if err != nil {
		panic("handler: session management module: " + err.Error())
	}
	r.sessionMgmt = mgmt
	r.logoutModule = newLogout(
		deps.Revocation,
		func(ctx context.Context, scope platformcred.Scope, fallback *oidc.Client) {
			// scope.SessionID 是公开句柄：Back-Channel 的 sid 必须与 ID Token 的
			// sid 同源，RP 才能把登出通知对到自己的会话上。
			r.notifySessionLogout(ctx, scope.TenantID, scope.UserID, scope.SessionID, fallback)
		},
		func(w http.ResponseWriter, req *http.Request) {
			sessionissue.Clear(w, r.surface.CookieSecure(req))
		},
	)
	r.routesOn(deps.Surface)
	return r
}

// logout 返回构造期完成的登出模块；撤销 seam 与 HTTP 副作用由本路由提供。
func (r *OIDCRouter) logout() *logout { return r.logoutModule }

// notifySessionLogout 只会通知已登记且本次会话确实使用过的 RP。
// 签名/排队失败被记录为可观察故障，不回滚已完成的本地撤销，也不返回 200 冒充成功。
func (r *OIDCRouter) notifySessionLogout(ctx context.Context, tenantID, userID, sessionID string, fallback *oidc.Client) {
	if r.logoutNotifier == nil || sessionID == "" || tenantID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	ids := []string{}
	bound, err := r.sessionClients.ClientsForSession(ctx, tenantID, sessionID)
	if err != nil {
		slog.Warn("back-channel: session client lookup failed", "error", err, "tenant", tenantID)
	}
	ids = append(ids, bound...)
	if fallback != nil {
		ids = append(ids, fallback.ClientID)
	}
	seen := map[string]bool{}
	clients := []*oidc.Client{}
	for _, id := range ids {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		client, err := r.clients.GetByClientID(ctx, tenantID, id)
		if (oidc.ClientEligibility{
			Client: client, LookupErr: err, TargetTenant: tenantID, NeedLogoutURI: true,
		}).Decide() != oidc.ClientEligible {
			continue
		}
		clients = append(clients, client)
	}
	if len(clients) == 0 {
		return
	}
	if err := r.logoutNotifier.NotifySessionLogout(ctx, tenantID, userID, sessionID, clients); err != nil {
		slog.Warn("back-channel: logout notification enqueue failed", "error", err, "tenant", tenantID)
	}
}

func (r *OIDCRouter) ServeHTTP(w http.ResponseWriter, req *http.Request) { r.surface.ServeHTTP(w, req) }

// Mount 把 OIDC 端点声明挂到组合 surface。构造期已挂到同一实例时直接返回，
// 避免同一 surface 上重复注册导致 gin panic。
func (r *OIDCRouter) Mount(s *httpsurface.Surface) {
	if s == nil || s == r.surface {
		return
	}
	r.surface = s
	r.routesOn(s)
}

func (r *OIDCRouter) routes() { r.routesOn(r.surface) }

func (r *OIDCRouter) routesOn(s *httpsurface.Surface) {
	loginLimit := r.limiter.Middleware("login")
	introspectLimit := r.limiter.Middleware("token")
	pathTenant := func(method, path string, handler gin.HandlerFunc, middlewares ...gin.HandlerFunc) httpsurface.Route {
		return httpsurface.Route{
			Method: method, Path: "/t/:tenantID" + path,
			Tenant: httpsurface.TenantPathParam, TenantParam: "tenantID",
			Middlewares: middlewares, Handler: handler, BrowserNavigation: path == "/oauth2/authorize" || path == "/oauth2/end_session",
		}
	}
	s.Routes(
		httpsurface.Route{Method: http.MethodGet, Path: "/.well-known/openid-configuration", Handler: r.discovery},
		httpsurface.Route{Method: http.MethodGet, Path: "/.well-known/oauth-authorization-server", Handler: r.authorizationServerMetadata},
		httpsurface.Route{Method: http.MethodGet, Path: "/oauth2/jwks", Handler: r.jwks},
		// authorize 与 ssoLogin 都承载账密/会话认证，共用登录限流桶。
		httpsurface.Route{Method: http.MethodGet, Path: "/oauth2/authorize",
			Middlewares: []gin.HandlerFunc{r.protocolLimit("login")}, Handler: r.authorize, BrowserNavigation: true},
		// PAR 是 authorize 之前的一次参数投递，与 token 端点共用调用方限流桶。
		httpsurface.Route{Method: http.MethodPost, Path: "/oauth2/par",
			Middlewares: []gin.HandlerFunc{r.protocolLimit("token")}, Handler: r.par},
		httpsurface.Route{Method: http.MethodPost, Path: "/oauth2/token",
			Middlewares: []gin.HandlerFunc{r.protocolLimit("token")}, Handler: r.token},
		httpsurface.Route{Method: http.MethodPost, Path: "/oauth2/revoke", Handler: r.revokeToken},
		httpsurface.Route{Method: http.MethodPost, Path: "/oauth2/introspect",
			Middlewares: []gin.HandlerFunc{introspectLimit}, Handler: r.rfcIntrospect},
		httpsurface.Route{Method: http.MethodPost, Path: "/oauth2/authorize-check",
			Middlewares: []gin.HandlerFunc{introspectLimit}, Handler: r.authorizeCheck},
		httpsurface.Route{Method: http.MethodGet, Path: "/oauth2/userinfo", Handler: r.userinfo},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/consent/decision", Handler: r.consentDecision},
		httpsurface.Route{Method: http.MethodGet, Path: "/api/v1/me/grants", Handler: r.listGrants},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/me/grants/revoke", Handler: r.revokeGrant},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/terms/accept",
			Tenant: httpsurface.TenantHeader, Handler: r.termsAccept},
		httpsurface.Route{Method: http.MethodGet, Path: "/api/v1/me/data-export",
			Tenant: httpsurface.TenantHeader, Handler: r.dataExport},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/me/deletion-request",
			Tenant: httpsurface.TenantHeader, Handler: r.requestDeletion},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/sso/login",
			Tenant: httpsurface.TenantHeader, Middlewares: []gin.HandlerFunc{loginLimit}, Handler: r.ssoLogin},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/sso/logout", Handler: r.ssoLogout},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/sso/logout-all", Handler: r.ssoLogoutAll},
		httpsurface.Route{Method: http.MethodGet, Path: "/api/v1/sso/sessions", Handler: r.sessionsList},
		httpsurface.Route{Method: http.MethodDelete, Path: "/api/v1/sso/sessions/:sessionID", Handler: r.sessionRevoke},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/sso/sessions/revoke-others", Handler: r.sessionsRevokeOthers},
		httpsurface.Route{Method: http.MethodGet, Path: "/oauth2/end_session", Handler: r.endSession, BrowserNavigation: true},
		httpsurface.Route{Method: http.MethodPost, Path: "/oauth2/end_session", Handler: r.endSession, BrowserNavigation: true},
		pathTenant(http.MethodGet, "/.well-known/openid-configuration", r.discovery),
		pathTenant(http.MethodGet, "/.well-known/oauth-authorization-server", r.authorizationServerMetadata),
		pathTenant(http.MethodGet, "/oauth2/jwks", r.jwks),
		pathTenant(http.MethodGet, "/oauth2/authorize", r.authorize, r.protocolLimit("login")),
		pathTenant(http.MethodPost, "/oauth2/par", r.par, r.protocolLimit("token")),
		pathTenant(http.MethodPost, "/oauth2/token", r.token, r.protocolLimit("token")),
		// discovery 里的 revocation / end_session 用 per-tenant issuer 拼接，
		// 因此这两个端点必须有 pathTenant 变体，否则按文档拼出的 URL 会 404。
		pathTenant(http.MethodPost, "/oauth2/revoke", r.revokeToken),
		pathTenant(http.MethodGet, "/oauth2/end_session", r.endSession),
		pathTenant(http.MethodPost, "/oauth2/end_session", r.endSession),
		pathTenant(http.MethodGet, "/oauth2/userinfo", r.userinfo),
		pathTenant(http.MethodPost, "/oauth2/userinfo", r.userinfo),
		pathTenant(http.MethodPost, "/oauth2/introspect", r.rfcIntrospect, introspectLimit),
		pathTenant(http.MethodPost, "/oauth2/authorize-check", r.authorizeCheck, introspectLimit),
	)
}

// ssoConfig 加载租户 SSO 配置，仅供 authorize 的静默认证分支使用。
// 签发路径已改为 sessionissue.Issuer，不再经过这里。准入错误原样上抛。
func (r *OIDCRouter) ssoConfig(ctx context.Context, tenantID string) (domain.AuthPolicy, error) {
	adm, err := r.surface.Admit(ctx, tenantID)
	if err != nil {
		return domain.AuthPolicy{}, err
	}
	return adm.Config().Auth, nil
}

// ssoLogin 账密登录成功后建立 SSO 会话并下发 Cookie。
// 准入、SSO 开关、会话时长与 Cookie 属性全部由 sessionissue.Issuer 持有；
// 本函数只负责校验凭据与写响应，因此五条登录入口不可能在策略上分叉。
func (r *OIDCRouter) ssoLogin(c *gin.Context) {
	w, req := c.Writer, c.Request
	ticket, err := r.sessionIss.Admit(req.Context(), r.surface.TenantID(req))
	if err != nil {
		response.Fail(w, err) // 400 缺租户 / 403 关闭 SSO 或跨区 / 503 无法确认，均不可降级
		return
	}
	var in passwordLoginInput
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	ctx := domain.WithTenant(req.Context(), ticket.TenantID())
	flow := passwordLogin{
		auth: r.auth, auditor: r.auditor, iss: r.sessionIss, recovery: r.recovery,
		issuer: r.issuer, secure: r.surface.CookieSecure(req),
	}
	// 验证码字段与 /api/v1/auth/login 完全对齐：风控阈值命中后 usecase 在密码
	// 比对之前强制校验，SSO 入口若丢弃这些字段会形成永久登录死锁。
	// 含 needs_mfa / 受限绑定时返回 401 + mfa_token，登录到此中止。
	_, delivery, err := flow.Run(ctx, ticket.TenantID(), req, in)
	if err != nil {
		response.Fail(w, err)
		return
	}
	writeLoginDelivery(w, delivery, nil)
}

// ssoLogout 默认登出只作废当前可信登录会话；其他浏览器/设备保留。
// 退出所有设备必须调用显式的 /api/v1/sso/logout-all，不能由传入 UserID 隐式扩大。
func (r *OIDCRouter) ssoLogout(c *gin.Context) {
	w, req := c.Writer, c.Request
	// 主体解析委托给认证域统一的 SubjectResolver：登出接受 SSO 会话或 Bearer，
	// 信任规则与 X-User-ID 冲突检测都在 implementation 内，不再散落在此 handler。
	subject, apiErr := r.subject.Resolve(req, SubjectSessionOrBearer)
	if apiErr != nil {
		response.Fail(w, apiErr)
		return
	}
	flow := r.logout()
	scope, err := flow.Resolve(logoutEvidence{
		TenantID: subject.TenantID, UserID: subject.UserID,
		SessionID: subject.SessionHandle, JTI: subject.JTI, Trust: subject.Trust,
	})
	if err != nil {
		response.Fail(w, err)
		return
	}
	if err := flow.Execute(req.Context(), w, req, scope, nil, clearCookieAlways, ""); err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, map[string]string{"message": "logged out"})
}

// ssoLogoutAll 是显式的「退出所有设备」：递增账号凭据代际，全部旧认证失效。
// 它仍要求可验证的当前主体，不能仅凭请求体中的 user_id 调用。
func (r *OIDCRouter) ssoLogoutAll(c *gin.Context) {
	w, req := c.Writer, c.Request
	subject, apiErr := r.subject.Resolve(req, SubjectSessionOrBearer)
	if apiErr != nil {
		response.Fail(w, apiErr)
		return
	}
	if err := r.logout().RevokeAll(req.Context(), w, req, subject.TenantID, subject.UserID); err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, map[string]string{"message": "logged out everywhere"})
}

// sessionsList 列出当前用户的会话/设备。身份只从可信 SSO 会话解析——
// 请求体/header 中的 user_id 一律不接受；当前设备由同一会话的公开句柄标记。
// 响应里的 id 是句柄而不是 iam_sso Cookie 的值：列表会穿过浏览器 JS 与代理日志。
func (r *OIDCRouter) sessionsList(c *gin.Context) {
	w, req := c.Writer, c.Request
	subject, apiErr := r.subject.Resolve(req, SubjectSessionOnly)
	if apiErr != nil {
		response.Fail(w, apiErr)
		return
	}
	views, err := r.sessionMgmt.List(req.Context(), subject.TenantID, subject.UserID, subject.SessionHandle)
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, map[string]any{"sessions": views})
}

// sessionRevoke 撤销一个指定设备：目标必须属于当前可信主体，不能撤销他人会话。
// :sessionID 是设备列表返回的公开句柄，不是会话口令。
func (r *OIDCRouter) sessionRevoke(c *gin.Context) {
	w, req := c.Writer, c.Request
	subject, apiErr := r.subject.Resolve(req, SubjectSessionOnly)
	if apiErr != nil {
		response.Fail(w, apiErr)
		return
	}
	target := c.Param("sessionID")
	if target == "" {
		response.Fail(w, response.Invalid("sessionID", "required"))
		return
	}
	if err := r.sessionMgmt.Revoke(req.Context(), subject.TenantID, subject.UserID, target); err != nil {
		if errors.Is(err, sessionmgmt.ErrNotFound) {
			response.Fail(w, response.NewAPIError(response.CodeNotFound, "session not found", nil))
			return
		}
		response.Fail(w, err)
		return
	}
	response.OK(w, map[string]string{"message": "session revoked"})
}

// sessionsRevokeOthers 撤销当前设备之外的所有会话；当前会话由可信 Cookie 决定。
func (r *OIDCRouter) sessionsRevokeOthers(c *gin.Context) {
	w, req := c.Writer, c.Request
	subject, apiErr := r.subject.Resolve(req, SubjectSessionOnly)
	if apiErr != nil {
		response.Fail(w, apiErr)
		return
	}
	n, err := r.sessionMgmt.RevokeOthers(req.Context(), subject.TenantID, subject.UserID, subject.SessionHandle)
	if err != nil {
		if errors.Is(err, sessionmgmt.ErrNotFound) {
			response.Fail(w, response.NewAPIError(response.CodeNotFound, "current session not found", nil))
			return
		}
		response.Fail(w, err)
		return
	}
	response.OK(w, map[string]any{"revoked": n})
}

// metadataMap 是 OIDC Discovery 与 RFC 8414 AS Metadata 的唯一字段来源。
// 两份文档共有字段只在这里声明一次：任何一侧单独加字段都会立刻表现为漂移，
// 而不是让资源端读到两份互相矛盾的元数据。
//
// oidc 为 true 时追加 OIDC 专有字段（id_token 签名算法、claims、subject 类型、
// end_session、backchannel logout）；RFC 8414 文档不得包含它们。
func metadataMap(issuer string, oidc bool) map[string]any {
	m := map[string]any{
		"issuer":                                        issuer,
		"authorization_endpoint":                        issuer + "/oauth2/authorize",
		"token_endpoint":                                issuer + "/oauth2/token",
		"pushed_authorization_request_endpoint":         issuer + "/oauth2/par",
		"jwks_uri":                                      issuer + "/oauth2/jwks",
		"revocation_endpoint":                           issuer + "/oauth2/revoke",
		"introspection_endpoint":                        issuer + "/oauth2/introspect",
		"response_types_supported":                      []string{"code"},
		"response_modes_supported":                      []string{"query"},
		"grant_types_supported":                         []string{"authorization_code", "refresh_token", "client_credentials"},
		"token_endpoint_auth_methods_supported":         []string{"none", "client_secret_basic"},
		"revocation_endpoint_auth_methods_supported":    []string{"none", "client_secret_basic"},
		"introspection_endpoint_auth_methods_supported": []string{"client_secret_basic"},
		"code_challenge_methods_supported":              []string{"S256"},
		"scopes_supported":                              []string{"openid", "profile", "email", "phone"},
		"authorization_details_types_supported":         []string{},
		"dpop_signing_alg_values_supported":             []string{"RS256", "ES256"},
		// request_uri 只由 PAR 签发（RFC 9126）；JAR 的 request 参数仍不支持。
		"request_parameter_supported":     false,
		"request_uri_parameter_supported": true,
	}
	if !oidc {
		return m
	}
	m["userinfo_endpoint"] = issuer + "/oauth2/userinfo"
	m["end_session_endpoint"] = issuer + "/oauth2/end_session"
	m["backchannel_logout_supported"] = true
	m["backchannel_logout_session_supported"] = true
	m["subject_types_supported"] = []string{"public"}
	m["id_token_signing_alg_values_supported"] = []string{"RS256"}
	m["claims_supported"] = []string{"sub", "tid", "iss", "aud", "exp", "iat", "auth_time", "acr", "amr", "email", "email_verified", "phone_number", "phone_number_verified", "actor_type"}
	m["claims_parameter_supported"] = false
	m["prompt_values_supported"] = []string{"none", "login"}
	m["acr_values_supported"] = []string{"urn:iam:acr:mfa"}
	return m
}

// issuerFor 返回本次请求对应的 issuer 根：per-tenant 路由用租户 issuer，
// 根路由用部署 issuer。所有文档中的端点 URL 都必须以它为前缀。
func (r *OIDCRouter) issuerFor(c *gin.Context) string {
	if tenant := c.Param("tenantID"); tenant != "" {
		return r.keys.IssuerForTenant(tenant)
	}
	return r.issuer
}

func (r *OIDCRouter) discovery(c *gin.Context) {
	protocolJSON(c.Writer, 200, metadataMap(r.issuerFor(c), true))
}

// authorizationServerMetadata 提供 RFC 8414 文档：纯 OAuth 2.0 客户端不应为了
// 发现端点而读取 OIDC 专有字段。
func (r *OIDCRouter) authorizationServerMetadata(c *gin.Context) {
	protocolJSON(c.Writer, 200, metadataMap(r.issuerFor(c), false))
}

func (r *OIDCRouter) jwks(c *gin.Context) {
	w := c.Writer
	// 按租户返回公钥集：discovery 的 issuer 是 per-tenant 的，JWKS 也必须
	// 随租户隔离，否则资源端按 issuer 取 JWKS 会跨租户接受 token。
	data, err := r.keys.JWKSWithContext(c.Request.Context(), c.Param("tenantID"))
	if err != nil {
		response.Fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// authorize 支持 SSO Session 静默认证：
//   - prompt=none：无有效 SSO Session 时按 OIDC 规范返回 error=login_required；
//   - 有 SSO Session：直接签发 code（跨应用静默认证）；
//   - 无有效 SSO Session：统一 login_required 回跳；本端点不接受 URL query 账密，
//     登录必须由托管登录页走 /api/v1/sso/login 建立会话后再回到 authorize。
func (r *OIDCRouter) authorize(c *gin.Context) {
	w, req := c.Writer, c.Request
	// Local failures use the browser surface; validated callback redirects below
	// remain unchanged. Token and other protocol endpoints still use JSON.
	protocolFail := func(_ http.ResponseWriter, err error) { authorizeFailure(c, err) }
	q := req.URL.Query()
	for key, values := range q {
		if len(values) != 1 {
			authorizeFailure(c, oidc.ProtocolError("invalid_request", "duplicate "+key))
			return
		}
	}
	tenantID := strings.TrimSpace(q.Get("tenant_id"))
	if tenantID == "" {
		tenantID = r.surface.TenantID(req)
	}
	// PAR 记录自带租户：根 issuer 上的 authorize 可以只带 request_uri。
	// 一次性消费发生在这里——request_uri 的重放不可能进入后续流程。
	requestURI := strings.TrimSpace(q.Get("request_uri"))
	var pushed parstore.Record
	if requestURI != "" {
		rec, err := r.pushed.Take(req.Context(), requestURI)
		if err != nil {
			if errors.Is(err, parstore.ErrInvalidRequestURI) {
				err = oidc.ProtocolError("invalid_request", "request_uri is unknown or expired")
			}
			protocolFail(w, err)
			return
		}
		pushed = rec
		if tenantID == "" {
			tenantID = rec.TenantID
		}
	}
	if tenantID == "" {
		protocolFail(w, oidc.ProtocolError("invalid_request", "tenant_id is required"))
		return
	}
	// /authorize 不经过 tenantMiddleware（租户来自 query），必须在此挂载请求级
	// memo：PAR 开关、ssoConfig / Login / Flow.Authorize 三处 Admit 与签发门禁
	// 共用同一请求上下文，底层权威查询每请求只做一次。
	ctx := credentialgate.WithMemo(tenantadmission.WithRequestMemo(
		domain.WithTenant(req.Context(), tenantID)))
	// PAR 开关属于租户策略，必须在读取授权参数之前确定：参数来自哪里决定了
	// 谁能改写这次授权请求。
	policy, err := r.ssoConfig(ctx, tenantID)
	if err != nil {
		protocolFail(w, err)
		return
	}
	if q, err = r.authorizeParams(q, pushed, requestURI, tenantID, policy); err != nil {
		protocolFail(w, err)
		return
	}
	clientID := q.Get("client_id")
	client, err := r.clients.GetByClientID(ctx, tenantID, clientID)
	if err != nil || client == nil {
		if err == nil || errors.Is(err, oidc.ErrClientNotFound) {
			err = oidc.ProtocolError("invalid_request", "client is not registered")
		}
		protocolFail(w, err)
		return
	}
	redirectURI := q.Get("redirect_uri")
	if !client.AllowsRedirect(redirectURI) {
		protocolFail(w, oidc.ProtocolError("invalid_request", "redirect_uri is not registered"))
		return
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
	redirectError := func(err error) {
		var oauth *oidc.OAuthError
		if errors.As(err, &oauth) && oauth.Status < 500 {
			target, _ := oidc.CallbackURL(redirectURI, url.Values{"error": {oauth.Code}, "error_description": {oauth.Description}, "state": {authReq.State}})
			http.Redirect(w, req, target, 302)
		} else {
			protocolFail(w, err)
		}
	}
	if err := client.Check("authorization_code", authReq.Scope, authReq.Resource); err != nil {
		redirectError(err)
		return
	}
	if !sliceContains(strings.Fields(authReq.Scope), "openid") {
		redirectError(oidc.ProtocolError("invalid_scope", "openid scope is required"))
		return
	}
	if authReq.ResponseType != "code" {
		redirectError(oidc.ProtocolError("unsupported_response_type", "only code is supported"))
		return
	}
	// R-11：解析标准 step-up 参数；JAR 的 request 与 claims 参数仍不支持。
	// request_uri 已由 PAR 通道消费，不再出现在这里。
	for _, key := range []string{"request", "claims"} {
		if q.Has(key) {
			redirectError(oidc.ProtocolError("invalid_request", key+" is not supported"))
			return
		}
	}
	if q.Get("response_mode") != "" && q.Get("response_mode") != "query" {
		redirectError(oidc.ProtocolError("invalid_request", "unsupported response_mode"))
		return
	}
	stepUp, err := ParseStepUp(q)
	if err != nil {
		redirectError(oidc.ProtocolError("invalid_request", "unsupported prompt/max_age/acr_values"))
		return
	}
	if err := authReq.Validate(); err != nil {
		redirectError(oidc.ProtocolError("invalid_request", err.Error()))
		return
	}

	var subject authn.Context
	var sessionHandle string
	freshAuth := false // 一次性授权事务（托管登录页刚认证）为真；复用 SSO 会话为假

	// 优先尝试 SSO Session（由租户开关控制）。
	if policy.SSOEnabled {
		if cookie, err := req.Cookie(sessionissue.CookieName); err == nil && cookie.Value != "" {
			sess, err := r.sessions.Get(ctx, tenantID, cookie.Value)
			switch {
			case err == nil && sess != nil:
				// 会话只提供「原认证的真实事实」，是否满足当前要求由下面统一判定。
				// 传给 token 的是公开句柄：sid 会出现在签发给 RP 的 token 里。
				subject = sess.AuthContext()
				sessionHandle = sess.Handle
				// 滑动续期：只延长有效期，不改变原认证时间（C36）。
				_ = r.sessions.Touch(ctx, tenantID, cookie.Value, time.Duration(policy.SSOSessionTTL)*time.Second)
			case err == nil || errors.Is(err, sso.ErrNoSession):
				// 确实没有会话：正常走「无会话」分支，未登录统一 login_required 回跳。
			default:
				// 会话存储故障不是「没有会话」：不能退化成账密认证，
				// 否则静默认证链路会在基础设施故障时悄悄改变认证方式。
				protocolFail(w, response.NewAPIError(response.CodeStateUnavailable,
					"SSO session store is temporarily unavailable", nil))
				return
			}
		}
	}

	// 没有可复用会话时接受一次性授权事务：这是 SSO 关闭时完成本次授权的唯一路径。
	if subject.UserID == "" {
		if txnToken := strings.TrimSpace(q.Get("txn")); txnToken != "" {
			txnSubject, apiErr := r.takeTransaction(ctx, txnToken, authReq)
			if apiErr != nil {
				protocolFail(w, apiErr)
				return
			}
			subject = txnSubject
			freshAuth = true
		}
	}

	if subject.UserID == "" {
		// 无有效会话/事务：不再从 URL query 读 identifier/password 做账密认证。
		// query 中的密码会落进访问日志、浏览器历史与 Referer；托管登录页负责建立
		// 会话（/api/v1/sso/login），本端点只接受 OIDC 标准参数 + 已登录会话。
		// prompt=none 与默认模式统一按 login_required 回跳，不暴露账密兜底。
		u, _ := oidc.CallbackURL(redirectURI, url.Values{"error": {"login_required"}, "state": {authReq.State}})
		http.Redirect(w, req, u, http.StatusFound)
		return
	}

	// R-11：OIDC 认证保证要求在当前事实上判定，不满足时回 login_required；
	// prompt=none 语义不变（无有效会话直接回 login_required）。
	if !stepUp.Satisfied(subject, freshAuth, time.Now().UTC()) {
		u, _ := oidc.CallbackURL(redirectURI, url.Values{
			"error": {"login_required"}, "error_description": {"authentication requirements not satisfied"},
			"state": {authReq.State},
		})
		http.Redirect(w, req, u, http.StatusFound)
		return
	}

	// 当前策略判定：策略升级后旧的弱保证会话不得直接换码（N04/C04/C35）。
	decision, apiErr := r.decideSubject(ctx, subject)
	if apiErr != nil {
		protocolFail(w, apiErr)
		return
	}
	if !decision.Complete() {
		u, _ := oidc.CallbackURL(redirectURI, url.Values{
			"error": {"login_required"}, "error_description": {"additional authentication is required"},
			"state": {authReq.State},
		})
		http.Redirect(w, req, u, http.StatusFound)
		return
	}

	// consent 关卡（R-06/R-10）：租户要求同意且现有 grant 未覆盖本次 scope 时，
	// 把已认证主体与本次请求绑定进一次性事务，跳转托管同意页；不在 URL 里
	// 回传密码/凭据，也不跳过同意直接签码。
	if policy.ConsentRequired {
		active, err := r.consents.Active(ctx, tenantID, subject.UserID, clientID)
		if err != nil && !errors.Is(err, consent.ErrNoGrant) {
			redirectError(response.NewAPIError(response.CodeStateUnavailable, "consent state unavailable", nil))
			return
		}
		if !consent.Satisfied(active, authReq.Scope) {
			if r.sessionIss.Transactions() == nil {
				redirectError(response.NewAPIError(response.CodeStateUnavailable,
					"authorization transaction store is not configured", nil))
				return
			}
			txnToken, err := r.sessionIss.Transactions().Issue(ctx, authtxn.Transaction{
				Subject: subject,
				Binding: authtxn.Binding{
					ClientID: clientID, RedirectURI: redirectURI, ResponseType: authReq.ResponseType,
					Scope: authReq.Scope, State: authReq.State, Nonce: authReq.Nonce,
					CodeChallenge: authReq.CodeChallenge, CodeChallengeMethod: authReq.CodeChallengeMethod,
					Resource: authReq.Resource,
				},
			})
			if err != nil {
				redirectError(err)
				return
			}
			link, err := pagelinks.Resolve(r.consentBase, "/consent", tenantID, txnToken)
			if err != nil {
				redirectError(response.NewAPIError(response.CodeStateUnavailable, "consent page unavailable", nil))
				return
			}
			http.Redirect(w, req, link, http.StatusFound)
			return
		}
	}
	r.completeAuthorization(ctx, w, req, authReq, subject, sessionHandle, redirectError)
}

// completeAuthorization 是 authorize 与同意决策端点共用的最后一步：
// 把真实认证事实固化进授权码，再重定向回 RP。
// sessionHandle 是公开会话句柄：它进 token 的 sid 与 RP 绑定索引，绝不能是 Cookie 口令。
func (r *OIDCRouter) completeAuthorization(ctx context.Context, w http.ResponseWriter, req *http.Request,
	authReq oidc.AuthRequest, subject authn.Context, sessionHandle string, redirectError func(error)) {
	authReq.SessionID = sessionHandle // 让 token 继承会话句柄，登出时可按 sid 撤销
	authReq.Methods = subject.Methods
	authReq.AuthTime = subject.AuthTime
	authReq.CredentialVersion = subject.CredentialVersion
	// 交集签发：请求 scope 与主体实际权限码求交，OIDC 内建 scope 保留。
	// 查询失败必须 fail-closed（503），不能退化成「没有任何权限」而签出
	// 一个看起来正常的空 scope token。
	granted, err := r.permissions.PermissionsFor(ctx, authReq.TenantID, subject.UserID)
	if err != nil {
		redirectError(err)
		return
	}
	authReq.Scope = scopecheck.Narrow(authReq.Scope, func(code string) bool {
		return sliceContains(granted, code)
	})
	url, err := r.flow.Authorize(ctx, authReq, subject.UserID)
	if err != nil {
		redirectError(err)
		return
	}
	if sessionHandle != "" {
		if err := r.sessionClients.BindClient(context.WithoutCancel(ctx), authReq.TenantID, sessionHandle, authReq.ClientID); err != nil {
			slog.Warn("back-channel: bind session client failed", "error", err, "tenant", authReq.TenantID)
		}
	}
	http.Redirect(w, req, url, http.StatusFound)
}

// takeTransaction 消费一次性授权事务，并校验它与本次授权请求逐项一致。
// 任何一项不一致都不得完成：否则同一事务可被改投其他客户端或回调。
func (r *OIDCRouter) takeTransaction(ctx context.Context, token string, req oidc.AuthRequest) (authn.Context, error) {
	if r.sessionIss == nil || r.sessionIss.Transactions() == nil {
		return authn.Context{}, response.NewAPIError(response.CodeStateUnavailable,
			"authorization transaction store is not configured", nil)
	}
	txn, err := r.sessionIss.Transactions().Take(ctx, token)
	if err != nil {
		if errors.Is(err, authtxn.ErrInvalidTransaction) {
			return authn.Context{}, response.NewAPIError(response.CodeUnauthorized,
				"authorization transaction is invalid or expired", nil)
		}
		return authn.Context{}, err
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
func (r *OIDCRouter) decideSubject(ctx context.Context, subject authn.Context) (authn.Decision, error) {
	result, err := r.auth.Completion().Reuse(ctx, subject)
	if err != nil {
		return authn.Decision{}, err
	}
	return result.Decision, nil
}

func (r *OIDCRouter) token(c *gin.Context) {
	w, req := c.Writer, c.Request
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if err := req.ParseForm(); err != nil {
		protocolFail(w, oidc.ProtocolError("invalid_request", "invalid form"))
		return
	}
	form := req.PostForm
	for key, values := range form {
		if len(values) != 1 {
			protocolFail(w, oidc.ProtocolError("invalid_request", "duplicate "+key))
			return
		}
	}
	grantType := form.Get("grant_type")
	if grantType != "authorization_code" && grantType != "refresh_token" && grantType != "client_credentials" {
		protocolFail(w, oidc.ProtocolError("unsupported_grant_type", "unsupported grant_type"))
		return
	}
	// DPoP：请求头存在即必须校验通过；校验器未装配时拒绝（fail-closed）。
	// jkt 通过 ctx 绑定到 token 的 cnf，资源端后续必须出示持有证明。
	// htu 必须按本次请求的 issuer 根比对：per-tenant 端点签出的证明 htu 是
	// /t/:tenantID/oauth2/token，用部署 issuer 比对会让所有租户路径恒失败。
	dpopJKT := ""
	if proof := strings.TrimSpace(req.Header.Get("DPoP")); proof != "" {
		if r.dpopVerify == nil {
			protocolFail(w, oidc.ProtocolError("invalid_request", "DPoP is not available"))
			return
		}
		p, err := r.dpopVerify.Verify(req.Context(), proof, http.MethodPost, r.issuerFor(c)+"/oauth2/token", "")
		if err != nil {
			protocolFail(w, oidc.ProtocolError("invalid_dpop_proof", "DPoP proof verification failed"))
			return
		}
		dpopJKT = p.JKT
	}
	// client_credentials 没有授权码/refresh token 可派生租户：租户来自 path/header，
	// 且强制 client_secret_basic（与 R-13 introspect 调用方同一认证语义）。
	if grantType == "client_credentials" {
		r.clientCredentials(c, form, dpopJKT)
		return
	}
	clientID, method, secret := form.Get("client_id"), "none", ""
	if form.Has("client_secret") {
		protocolFail(w, oidc.ProtocolError("invalid_request", "client_secret_post is not supported"))
		return
	}
	if req.Header.Get("Authorization") != "" {
		id, password, ok := req.BasicAuth()
		if !ok {
			protocolFail(w, &oidc.OAuthError{Code: "invalid_client", Description: "client authentication failed", Status: 401})
			return
		}
		var err error
		id, err = url.QueryUnescape(id)
		if err != nil {
			protocolFail(w, oidc.ProtocolError("invalid_request", "invalid client encoding"))
			return
		}
		secret, err = url.QueryUnescape(password)
		if err != nil {
			protocolFail(w, oidc.ProtocolError("invalid_request", "invalid client encoding"))
			return
		}
		if clientID != "" && clientID != id {
			protocolFail(w, oidc.ProtocolError("invalid_request", "conflicting client_id"))
			return
		}
		clientID, method = id, "client_secret_basic"
	}
	if clientID == "" {
		protocolFail(w, oidc.ProtocolError("invalid_request", "client_id is required"))
		return
	}
	credential := form.Get("code")
	if grantType == "refresh_token" {
		credential = form.Get("refresh_token")
	}
	tenant, tenantErr := r.flow.TokenTenant(req.Context(), grantType, credential)
	if tenantErr != nil {
		protocolFail(w, tenantErr)
		return
	}
	expected := c.Param("tenantID")
	if expected == "" {
		expected = r.surface.TenantID(req)
	}
	if expected != "" && expected != tenant {
		protocolFail(w, oidc.ProtocolError("invalid_grant", "credential belongs to another identity domain"))
		return
	}
	// /token 同样不经过 tenantMiddleware（租户来自 code/refresh token），
	// 在这里挂请求级 memo：surface.Admit、客户端策略、Flow 签发与两次 Sign
	// 共享同一请求上下文，避免重复查租户版本与凭据状态。
	ctx := credentialgate.WithMemo(tenantadmission.WithRequestMemo(
		domain.WithTenant(req.Context(), tenant)))
	ctx = oidc.WithClientAuthentication(ctx, tenant, clientID, method, secret)
	if dpopJKT != "" {
		ctx = oidc.WithDPoP(ctx, dpopJKT)
	}
	if grantType == "refresh_token" {
		// request_id 是可选扩展；同一次重试必须保留原 ID 与参数。
		ctx = oidc.WithRefreshRequest(ctx, form.Get("request_id"), oidc.RefreshFingerprint(form))
	}
	if _, err := r.surface.Admit(ctx, tenant); err != nil {
		protocolFail(w, err)
		return
	}
	var tokens *oidc.TokenResponse
	var err error
	switch grantType {
	case "authorization_code":
		tokens, err = r.flow.Exchange(ctx,
			form.Get("code"), form.Get("code_verifier"),
			clientID, form.Get("redirect_uri"))
	case "refresh_token":
		if form.Has("scope") || form.Has("resource") {
			protocolFail(w, oidc.ProtocolError("invalid_request", "refresh uses the original grant scope and resource"))
			return
		}
		tokens, err = r.flow.Refresh(ctx, form.Get("refresh_token"))
	default:
		err = response.NewAPIError(response.CodeValidation, "unsupported grant_type", nil)
	}
	if err != nil {
		protocolFail(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	protocolJSON(w, 200, tokens)
}

// clientCredentials 处理机器主体取 token：租户来自 path（已由 middleware 绑定），
// 凭证强制 client_secret_basic。所有失败都不区分 client 不存在与 secret 错误。
func (r *OIDCRouter) clientCredentials(c *gin.Context, form url.Values, dpopJKT string) {
	w, req := c.Writer, c.Request
	if form.Has("client_secret") || form.Has("assertion") {
		protocolFail(w, oidc.ProtocolError("invalid_request", "only client_secret_basic is supported"))
		return
	}
	id, secret, ok := req.BasicAuth()
	if !ok {
		protocolFail(w, &oidc.OAuthError{Code: "invalid_client", Description: "client authentication failed", Status: 401})
		return
	}
	var err error
	id, err = url.QueryUnescape(id)
	if err != nil {
		protocolFail(w, oidc.ProtocolError("invalid_request", "invalid client encoding"))
		return
	}
	secret, err = url.QueryUnescape(secret)
	if err != nil {
		protocolFail(w, oidc.ProtocolError("invalid_request", "invalid client encoding"))
		return
	}
	if form.Has("client_id") && form.Get("client_id") != id {
		protocolFail(w, oidc.ProtocolError("invalid_request", "conflicting client_id"))
		return
	}
	tenant := c.Param("tenantID")
	if tenant == "" {
		tenant = r.surface.TenantID(req)
	}
	if tenant == "" {
		protocolFail(w, oidc.ProtocolError("invalid_request", "tenant is required for client_credentials"))
		return
	}
	resource := form.Get("resource")
	if resource == "" {
		resource = oidc.UserinfoAudience
	}
	ctx := credentialgate.WithMemo(tenantadmission.WithRequestMemo(
		domain.WithTenant(req.Context(), tenant)))
	ctx = oidc.WithClientAuthentication(ctx, tenant, id, "client_secret_basic", secret)
	if dpopJKT != "" {
		ctx = oidc.WithDPoP(ctx, dpopJKT)
	}
	// 调用方认证必须先于任何服务账户/权限查询：否则未认证请求也能靠
	// 「client 不存在 / 非服务账户 / RBAC 不含某 scope」的响应差异枚举
	// client_id 与权限集。不存在、类型不符、secret 错误统一同一个 401，
	// 只有认证通过之后才允许暴露 ServiceAccountID 与 RBAC 的判定结果。
	invalidClient := &oidc.OAuthError{Code: "invalid_client", Description: "client authentication failed", Status: 401}
	client, err := r.clients.GetByClientID(ctx, tenant, id)
	if err != nil {
		if errors.Is(err, oidc.ErrClientNotFound) {
			protocolFail(w, invalidClient)
			return
		}
		// 基础设施故障必须保持 fail-closed 503，不能伪装成认证失败。
		protocolFail(w, err)
		return
	}
	if client == nil {
		protocolFail(w, invalidClient)
		return
	}
	if err := client.Authenticate("client_secret_basic", secret); err != nil {
		protocolFail(w, invalidClient)
		return
	}
	if client.ServiceAccountID == "" {
		protocolFail(w, oidc.ProtocolError("unauthorized_client", "client is not a service account"))
		return
	}
	// 机器主体的 scope 也必须落在角色权限内：否则 client_credentials
	// 的 scope 与 RBAC 是两套并行机制，应用可以靠申请 scope 提权。
	granted, err := r.permissions.PermissionsFor(ctx, tenant, client.ServiceAccountID)
	if err != nil {
		protocolFail(w, err)
		return
	}
	requested := form.Get("scope")
	scope := scopecheck.Narrow(requested, func(code string) bool {
		return sliceContains(granted, code)
	})
	if scopecheck.HasBusinessScope(requested) && !scopecheck.HasBusinessScope(scope) {
		protocolFail(w, oidc.ProtocolError("invalid_scope", "service account has none of the requested scopes"))
		return
	}
	tokens, err := r.flow.ClientCredentials(ctx, tenant, id, scope, resource)
	if err != nil {
		protocolFail(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	protocolJSON(w, 200, tokens)
}

// revokeToken 实现 RFC 7009 撤销端点。判定顺序固定为「调用方认证 → token 归属 →
// 撤销」，前两步任何一步不满足都不撤销：
//   - 调用方必须按 discovery 声明的方式认证（confidential 用 client_secret_basic，
//     public 用 client_id），失败统一 401 invalid_client，不区分「不存在」与
//     「secret 错误」；
//   - token 的租户与 client_id 必须属于该调用方，否则按 RFC 7009 §2.2 返回
//     200 {"revoked": false}，不把端点变成 token 存在性探针；
//   - access token 与 refresh token 都必须支持；token_type_hint 只影响尝试顺序。
//
// 已失效的 token 同样返回成功（幂等），避免泄露 token 状态。
func (r *OIDCRouter) revokeToken(c *gin.Context) {
	w, req := c.Writer, c.Request
	if err := req.ParseForm(); err != nil {
		protocolFail(w, oidc.ProtocolError("invalid_request", "malformed request body"))
		return
	}
	token := strings.TrimSpace(req.PostForm.Get("token"))
	tenantID, err := r.revokeTenant(c, token)
	if err != nil {
		protocolFail(w, err)
		return
	}
	if tenantID == "" {
		// 没有身份域就无法定位调用方 client，按「调用方未认证」拒绝。
		protocolFail(w, &oidc.OAuthError{Code: "invalid_client", Description: "tenant is required", Status: 401})
		return
	}
	client, err := r.revokeCaller(req, tenantID)
	if err != nil {
		protocolFail(w, err)
		return
	}
	revoked := false
	if token != "" {
		if strings.EqualFold(strings.TrimSpace(req.PostForm.Get("token_type_hint")), "refresh_token") {
			revoked, err = r.revokeRefreshToken(req.Context(), tenantID, client, token)
			if !revoked && err == nil {
				revoked, err = r.revokeAccessToken(req.Context(), tenantID, client, token)
			}
		} else {
			revoked, err = r.revokeAccessToken(req.Context(), tenantID, client, token)
			if !revoked && err == nil {
				revoked, err = r.revokeRefreshToken(req.Context(), tenantID, client, token)
			}
		}
		if err != nil {
			protocolFail(w, err)
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	response.OK(w, map[string]any{"revoked": revoked})
}

// revokeTenant 定位调用方所属身份域：路径租户 → 请求头租户 → 显式 tenant_id →
// token 自身的绑定。access token 的 tid 是未验签提示，它只决定去哪个租户查
// client 与密钥环，认证与验签仍必须通过；refresh token 是不透明凭证，租户只能
// 从存储里的原始授权绑定读出（与 /oauth2/token 解析 refresh 的租户同一条路）。
func (r *OIDCRouter) revokeTenant(c *gin.Context, token string) (string, error) {
	if tenant := strings.TrimSpace(c.Param("tenantID")); tenant != "" {
		return tenant, nil
	}
	if tenant := strings.TrimSpace(r.surface.TenantID(c.Request)); tenant != "" {
		return tenant, nil
	}
	if tenant := strings.TrimSpace(c.PostForm("tenant_id")); tenant != "" {
		return tenant, nil
	}
	if token == "" {
		return "", nil
	}
	if hinted, err := oidc.UnverifiedTenantID(token); err == nil && hinted != "" {
		return hinted, nil
	}
	grant, err := r.flow.InspectRefreshToken(c.Request.Context(), token)
	switch {
	case err == nil:
		return grant.TenantID, nil
	case errors.Is(err, oidc.ErrRefreshInvalid):
		return "", nil
	default:
		// 凭证存储不可用时不能把它读成「租户不存在」，否则 503 会被伪装成 401。
		return "", err
	}
}

// revokeCaller 认证撤销端点的调用方。client 不存在、租户不符、类型/认证方式不匹配
// 与 secret 错误返回同一个 401，调用方无法据此判断 client_id 是否真实存在。
func (r *OIDCRouter) revokeCaller(req *http.Request, tenantID string) (*oidc.Client, error) {
	invalid := &oidc.OAuthError{Code: "invalid_client", Description: "client authentication failed", Status: 401}
	if req.PostForm.Has("client_secret") || req.PostForm.Has("assertion") {
		return nil, oidc.ProtocolError("invalid_request", "only client_secret_basic is supported")
	}
	clientID, method, secret := strings.TrimSpace(req.PostForm.Get("client_id")), "none", ""
	if req.Header.Get("Authorization") != "" {
		id, password, ok := req.BasicAuth()
		if !ok {
			return nil, invalid
		}
		var err error
		if id, err = url.QueryUnescape(id); err != nil {
			return nil, invalid
		}
		if secret, err = url.QueryUnescape(password); err != nil {
			return nil, invalid
		}
		if clientID != "" && clientID != id {
			return nil, oidc.ProtocolError("invalid_request", "conflicting client_id")
		}
		clientID, method = id, "client_secret_basic"
	}
	if clientID == "" {
		return nil, invalid
	}
	client, err := r.clients.GetByClientID(req.Context(), tenantID, clientID)
	if err != nil || client == nil || client.TenantID != tenantID || client.ClientID != clientID {
		return nil, invalid
	}
	if err := client.Authenticate(method, secret); err != nil {
		return nil, invalid
	}
	return client, nil
}

// revokeAccessToken 只撤销调用方自己的 access token：验签必须通过调用方已登记的
// audience，且 claims 的租户与 client_id 与调用方一致。别人的 token 不撤销，
// 返回 revoked:false；只有权威状态不可用时才上抛 503，不把它伪装成「没这个 token」。
func (r *OIDCRouter) revokeAccessToken(ctx context.Context, tenantID string, client *oidc.Client, token string) (bool, error) {
	for _, audience := range client.ResourceAudiences {
		claims, err := r.keys.VerifyAccessToken(ctx, token, audience)
		if err != nil {
			if errors.Is(err, oidc.ErrRevocationUnavailable) {
				return false, response.NewAPIError(response.CodeStateUnavailable, "credential state unavailable", nil)
			}
			continue
		}
		if claims.TenantID != tenantID || claims.ClientID != client.ClientID {
			return false, nil
		}
		// 单 Token 撤销只作用于明确获准的 JTI；同时知道 UserID 不得扩大为账号级。
		if err := r.revocation.Revoke(ctx, platformcred.Scope{
			TenantID: claims.TenantID, UserID: claims.Subject,
			JTI: claims.JTI, Target: platformcred.TargetToken, Reason: platformcred.ReasonLogout,
		}); err != nil {
			return false, err
		}
		return true, nil
	}
	return false, nil
}

// revokeRefreshToken 只撤销调用方自己的 refresh token。归属校验用的是存储里的
// 原始授权绑定，不是请求声明；未知/过期 token 与「别人的 token」同样返回
// revoked:false，存储不可用则保持 503。
func (r *OIDCRouter) revokeRefreshToken(ctx context.Context, tenantID string, client *oidc.Client, token string) (bool, error) {
	grant, err := r.flow.InspectRefreshToken(ctx, token)
	if err != nil {
		if errors.Is(err, oidc.ErrRefreshInvalid) {
			return false, nil
		}
		return false, err
	}
	if grant.TenantID != tenantID || grant.ClientID != client.ClientID {
		return false, nil
	}
	return r.flow.RevokeRefreshToken(ctx, token)
}

// userinfoVerifier 把 userinfo 的 audience 策略绑定进 identity 的验签端口。
// 调用方只提供 token；audience 由服务端声明，不接受请求输入。
type userinfoVerifier struct{ keys *oidc.KeyManager }

func (v userinfoVerifier) VerifyToken(ctx context.Context, token string) (oidc.TokenClaims, error) {
	if v.keys == nil {
		return oidc.TokenClaims{}, oidc.ErrRevocationUnavailable
	}
	return v.keys.VerifyAccessToken(ctx, token, oidc.UserinfoAudience)
}

// userinfo 接受 Bearer 与 DPoP 两种认证方案，但 token 的 cnf.jkt 决定是否
// 必须出示持有证明：DPoP-bound token 按 Bearer 使用、或不带证明，一律 401。
func (r *OIDCRouter) userinfo(c *gin.Context) {
	w, req := c.Writer, c.Request
	scheme, token, ok := strings.Cut(strings.TrimSpace(req.Header.Get("Authorization")), " ")
	token = strings.TrimSpace(token)
	if !ok || token == "" || !(strings.EqualFold(scheme, "Bearer") || strings.EqualFold(scheme, "DPoP")) {
		protocolBearerError(w, "invalid_token", 401)
		return
	}
	resolved, reason, _ := r.identity.Resolve(req.Context(), token, c.Param("tenantID"))
	if reason != "" {
		if reason == identity.ReasonStateUnavailable {
			protocolFail(w, response.NewAPIError(response.CodeStateUnavailable, "identity state unavailable", nil))
			return
		}
		// revoked / expired / invalid / mismatch / missing 在 userinfo 协议里
		// 都是同一个 bearer 拒绝，不再各自解析错误文本。
		protocolBearerError(w, "invalid_token", 401)
		return
	}
	if code := r.dpopProofError(c, resolved.Claims, token); code != "" {
		protocolDPoPError(w, code, 401)
		return
	}
	r.writeUserinfo(c, resolved)
}

// CombinedRouter 把所有认证端点挂到同一张 route table。
// 它不再按路径前缀转发：端点在注册时就声明自己的完整路径，
// 因此新端点不会因漏改前缀清单而静默 404；未挂载的 adapter 路径仍然是 404。
type CombinedRouter struct {
	surface    *httpsurface.Surface
	auth       *Router
	oidc       *OIDCRouter
	captcha    *CaptchaRouter
	public     *PublicRouter
	webauthn   *WebAuthnRouter
	federation *FederationRouter
}

// CombinedRouterDeps is the complete endpoint graph. WebAuthn and Federation
// are configuration-driven optional modules; every other endpoint is required.
type CombinedRouterDeps struct {
	Surface    *httpsurface.Surface
	Auth       *Router
	OIDC       *OIDCRouter
	Captcha    *CaptchaRouter
	Public     *PublicRouter
	WebAuthn   *WebAuthnRouter
	Federation *FederationRouter
}

// NewCombinedRouter mounts every endpoint module on one route table. No module
// is attached after construction, so there is no partial HTTP surface.
func NewCombinedRouter(deps CombinedRouterDeps) *CombinedRouter {
	if deps.Surface == nil {
		panic("handler: HTTP surface is required")
	}
	c := &CombinedRouter{
		surface: deps.Surface, auth: deps.Auth, oidc: deps.OIDC,
		captcha: deps.Captcha, public: deps.Public,
		webauthn: deps.WebAuthn, federation: deps.Federation,
	}
	if c.auth != nil {
		c.auth.Mount(c.surface)
	}
	if c.oidc != nil {
		c.oidc.Mount(c.surface)
	}
	if c.captcha != nil {
		c.captcha.Mount(c.surface)
	}
	if c.public != nil {
		c.public.Mount(c.surface)
	}
	if c.webauthn != nil {
		c.webauthn.Mount(c.surface)
	}
	if c.federation != nil {
		c.federation.Mount(c.surface)
	}
	return c
}

func (c *CombinedRouter) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	c.surface.ServeHTTP(w, req)
}

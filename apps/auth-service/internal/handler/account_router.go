package handler

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion"
	"github.com/iam-platform/iam/apps/auth-service/internal/consent"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/identity"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionlogout"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionmgmt"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/gdpr"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/terms"
)

type AccountRouterDeps struct {
	Surface    *httpsurface.Surface
	Auth       *usecase.AuthUsecase
	Issuer     string
	Limiter    *ratelimit.Limiter
	Auditor    *notify.Auditor
	Sessions   sso.Store
	SessionIss *sessionissue.Issuer
	Logout     *sessionlogout.Module
	Clients    ClientReader
	Consents   *consent.Service
	Identity   *identity.Resolver
	Subject    *SubjectResolver
	Recovery   RecoveryService
	Terms      *terms.Service
	GDPR       *gdpr.Service
}
type AccountRouter struct {
	surface         *httpsurface.Surface
	auth            *usecase.AuthUsecase
	issuer          string
	limiter         *ratelimit.Limiter
	auditor         *notify.Auditor
	sessions        sso.Store
	sessionIss      *sessionissue.Issuer
	coordinator     *sessionlogout.Module
	clients         ClientReader
	consents        *consent.Service
	identity        *identity.Resolver
	subject         *SubjectResolver
	recovery        RecoveryService
	terms           *terms.Service
	gdpr            *gdpr.Service
	loginCompletion *authcompletion.Module
	logoutModule    *logout
	sessionMgmt     *sessionmgmt.Service
}

func NewAccountRouter(d AccountRouterDeps) *AccountRouter {
	if d.Surface == nil || d.Auth == nil || d.Limiter == nil || d.Auditor == nil || d.Sessions == nil || d.SessionIss == nil || d.Logout == nil || d.Clients == nil || d.Consents == nil || d.Identity == nil || d.Subject == nil || d.Recovery == nil || d.GDPR == nil {
		panic("handler: incomplete account module dependencies")
	}
	termsService := d.Terms
	if termsService == nil {
		termsService = terms.New(terms.NewMemoryStore())
	}
	a := &AccountRouter{
		surface:         d.Surface,
		auth:            d.Auth,
		issuer:          d.Issuer,
		limiter:         d.Limiter,
		auditor:         d.Auditor,
		sessions:        d.Sessions,
		sessionIss:      d.SessionIss,
		coordinator:     d.Logout,
		clients:         d.Clients,
		consents:        d.Consents,
		identity:        d.Identity,
		subject:         d.Subject,
		recovery:        d.Recovery,
		terms:           termsService,
		gdpr:            d.GDPR,
		loginCompletion: d.Auth.Completion().ForLogin(d.SessionIss, d.Issuer, d.Auditor),
	}
	a.logoutModule = newLogout(d.Logout, d.Logout.NotifyScope, func(w http.ResponseWriter, req *http.Request) { sessionissue.Clear(w, a.surface.CookieSecure(req)) })
	mgmt, err := sessionmgmt.New(sessionmgmt.Deps{Sessions: d.Sessions, Revocations: d.Logout, OnRevoked: d.Logout.NotifyRevokedSession})
	if err != nil {
		panic("handler: session management module: " + err.Error())
	}
	a.sessionMgmt = mgmt
	a.routesOn(d.Surface)
	return a
}
func (r *AccountRouter) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.surface.ServeHTTP(w, req)
}
func (r *AccountRouter) Mount(s *httpsurface.Surface) {
	if s == nil || s == r.surface {
		return
	}
	r.surface = s
	r.routesOn(s)
}
func (r *AccountRouter) logout() *logout { return r.logoutModule }
func (r *AccountRouter) routesOn(s *httpsurface.Surface) {
	loginLimit := r.limiter.Middleware("login")
	s.Routes(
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
	)
}

// ssoLogin 账密登录成功后建立 SSO 会话并下发 Cookie。
// 准入、SSO 开关、会话时长与 Cookie 属性全部由 sessionissue.Issuer 持有；
// 本函数只负责校验凭据与写响应，因此五条登录入口不可能在策略上分叉。
func (r *AccountRouter) ssoLogin(c *gin.Context) {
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
		auth: r.auth, auditor: r.auditor, completion: r.loginCompletion, recovery: r.recovery,
		secure: r.surface.CookieSecure(req),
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
func (r *AccountRouter) ssoLogout(c *gin.Context) {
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
func (r *AccountRouter) ssoLogoutAll(c *gin.Context) {
	w, req := c.Writer, c.Request
	subject, apiErr := r.subject.Resolve(req, SubjectSessionOrBearer)
	if apiErr != nil {
		response.Fail(w, apiErr)
		return
	}
	// 在撤销删除会话索引前先读取待通知的会话句柄；读取失败不阻塞权威下线。
	var handles []string
	if r.sessions != nil {
		if active, err := r.sessions.ListByUser(req.Context(), subject.TenantID, subject.UserID); err == nil {
			for _, sess := range active {
				if sess.Handle != "" {
					handles = append(handles, sess.Handle)
				}
			}
		}
	}
	if subject.SessionHandle != "" && !sliceContains(handles, subject.SessionHandle) {
		handles = append(handles, subject.SessionHandle)
	}
	if err := r.logout().RevokeAll(req.Context(), w, req, subject.TenantID, subject.UserID); err != nil {
		response.Fail(w, err)
		return
	}
	// 本地权威撤销完成后，为各会话补发 Back-Channel Logout 通知。
	for _, handle := range handles {
		r.coordinator.NotifyRevokedSession(req.Context(), subject.TenantID, subject.UserID, handle)
	}
	response.OK(w, map[string]string{"message": "logged out everywhere"})
}

// sessionsList 列出当前用户的会话/设备。身份只从可信 SSO 会话解析——
// 请求体/header 中的 user_id 一律不接受；当前设备由同一会话的公开句柄标记。
// 响应里的 id 是句柄而不是 iam_sso Cookie 的值：列表会穿过浏览器 JS 与代理日志。
func (r *AccountRouter) sessionsList(c *gin.Context) {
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
func (r *AccountRouter) sessionRevoke(c *gin.Context) {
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
func (r *AccountRouter) sessionsRevokeOthers(c *gin.Context) {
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

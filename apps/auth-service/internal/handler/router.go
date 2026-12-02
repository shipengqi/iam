// Package handler 提供认证面 HTTP 端点。
package handler

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/passwordreset"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// Router 注册认证端点（基于 Gin）。
type Router struct {
	surface       *httpsurface.Surface
	auth          *usecase.AuthUsecase
	generator     *captcha.Generator
	captchas      captcha.Store
	passwordReset *passwordreset.Service
	mfa           mfaVerifier
	mfaSubject    mfaSubjectResolver
	// needs_mfa 路径：待完成事务存储 + 会话签发 seam。
	challenges mfachallenge.Store
	sessionIss *sessionissue.Issuer
	// completion 是 MFA 完成的唯一状态机；由现有依赖惰性构造，装配无需新增 seam。
	completionModule *mfaComplete
	limiter    *ratelimit.Limiter
	// auditor 记录登录成功/失败的持久审计事实；生产由 outbox.Writer 支撑。
	auditor *notify.Auditor
	// issuer 是 SSO 关闭时返回的授权 URL 的根地址（未注入时退化为相对 URL）。
	issuer string
}

// SetSecureCookiePolicy 把部署级 HTTPS 判定交给 HTTP surface 统一持有。
func (r *Router) SetSecureCookiePolicy(fn func(*http.Request) bool) {
	if r.surface != nil {
		r.surface.SetSecureCookiePolicy(fn)
	}
}

// SetAuditor 注入持久审计写入口；缺失时登录链路不产生审计事实（旧装配）。
func (r *Router) SetAuditor(a *notify.Auditor) { r.auditor = a }

// SetIssuer 注入 issuer 根地址。生产 main.go 显式设置；缺失时授权 URL 为相对路径，
// 仍可完成本次授权，但跨域部署下前端需要自行补全。
func (r *Router) SetIssuer(issuer string) { r.issuer = issuer }

// limit 返回指定 scope 的限流中间件。限流器是构造必需依赖，注册路由时已捕获；
// 不存在「先注册 no-op、后 SetLimiter」的装配顺序。
func (r *Router) limit(scope string) gin.HandlerFunc {
	return r.limiter.Middleware(scope)
}

// SetPasswordReset 注入找回密码服务；未注入时端点保持占位行为，向后兼容。
func (r *Router) SetPasswordReset(svc *passwordreset.Service) { r.passwordReset = svc }

// SetMFA 注入真实 MFA 校验器与主体解析；未注入时 verify 端点明确提示未接入。
func (r *Router) SetMFA(v mfaVerifier, subject mfaSubjectResolver) {
	r.mfa = v
	r.mfaSubject = subject
}

// SetMFAChallengeLogin 注入 needs_mfa 验证成功后的挑战存储与会话签发 seam。
// 生产 main.go 必须显式注入；未注入时 verifyMfa 仅支持既有 Session step-up 路径。
func (r *Router) SetMFAChallengeLogin(c mfachallenge.Store, issuer *sessionissue.Issuer) {
	r.challenges = c
	r.sessionIss = issuer
}

// RouterDeps is the production interface of the login module. Fields that used
// to be injected after construction are present here, so a complete graph is
// one literal and a forgotten dependency is visible at the construction site.
type RouterDeps struct {
	Auth          *usecase.AuthUsecase
	Generator     *captcha.Generator
	Captchas      captcha.Store
	Limiter       *ratelimit.Limiter
	SecureCookie  func(*http.Request) bool
	Issuer        string
	Auditor       *notify.Auditor
	PasswordReset *passwordreset.Service
	MFA           mfaVerifier
	MFASubject    mfaSubjectResolver
	Challenges    mfachallenge.Store
	SessionIss    *sessionissue.Issuer
}

// NewRouterWithDeps constructs the whole module in one call.
func NewRouterWithDeps(deps RouterDeps) *Router {
	if deps.Auth == nil || deps.Limiter == nil || deps.Challenges == nil || deps.SessionIss == nil {
		panic("handler: incomplete login module dependencies")
	}
	gin.SetMode(gin.ReleaseMode)
	r := &Router{
		surface: httpsurface.New(httpsurface.Deps{SecureCookie: deps.SecureCookie}),
		auth:    deps.Auth, generator: deps.Generator,
		captchas: deps.Captchas, limiter: deps.Limiter,
		issuer: deps.Issuer, auditor: deps.Auditor,
		passwordReset: deps.PasswordReset, mfa: deps.MFA, mfaSubject: deps.MFASubject,
		challenges: deps.Challenges, sessionIss: deps.SessionIss,
	}
	r.routes()
	return r
}

// NewRouter is the legacy constructor kept for tests that wire a subset.
func NewRouter(auth *usecase.AuthUsecase, generator *captcha.Generator, captchas captcha.Store,
	limiter *ratelimit.Limiter) *Router {
	if limiter == nil {
		panic("handler: rate limiter is required")
	}
	gin.SetMode(gin.ReleaseMode)
	r := &Router{
		surface: httpsurface.New(httpsurface.Deps{}),
		auth:    auth, generator: generator, captchas: captchas, limiter: limiter,
	}
	r.routes()
	return r
}

// ServeHTTP 委托给唯一的 HTTP surface。
func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) { r.surface.ServeHTTP(w, req) }

// Mount 把同一组端点声明挂到组合 surface 的 route table 上。
func (r *Router) Mount(s *httpsurface.Surface) { r.routesOn(s) }

// HTTPDeps 让组合层复用本模块的租户准入与 Cookie 策略声明。
func (r *Router) HTTPDeps() httpsurface.Deps { return r.surface.Deps() }

func (r *Router) routes() { r.routesOn(r.surface) }

func (r *Router) routesOn(s *httpsurface.Surface) {
	s.Routes(
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/auth/login",
			Tenant: httpsurface.TenantHeader, Middlewares: []gin.HandlerFunc{r.limit("login")}, Handler: r.login},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/auth/register",
			Tenant: httpsurface.TenantHeader, Middlewares: []gin.HandlerFunc{r.limit("register")}, Handler: r.register},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/auth/forgot-password",
			Tenant: httpsurface.TenantHeader, Handler: r.forgotPassword},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/auth/reset-password",
			Tenant: httpsurface.TenantHeader, Middlewares: []gin.HandlerFunc{r.limit("reset")}, Handler: r.resetPassword},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/auth/mfa/verify", Handler: r.verifyMfa},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/auth/mfa/enroll", Handler: r.enrollMfa},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/auth/mfa/confirm",
			Middlewares: []gin.HandlerFunc{r.limit("login")}, Handler: r.confirmMfa},
		httpsurface.Route{Method: http.MethodGet, Path: "/api/v1/auth/captcha",
			Tenant: httpsurface.TenantHeader, Middlewares: []gin.HandlerFunc{r.limit("captcha")}, Handler: r.getCaptcha},
	)
}

// auditLogin writes the durable login fact. A missing auditor preserves old
// assembly behaviour; a configured but failing writer fails the request closed.
func (r *Router) auditLogin(ctx context.Context, actorID, identifier, outcome string,
	req *http.Request, extra map[string]any) error {
	return recordLoginAudit(ctx, r.auditor, actorID, identifier, outcome, req, extra)
}

func recordLoginAudit(ctx context.Context, auditor *notify.Auditor, actorID, identifier, outcome string,
	req *http.Request, extra map[string]any) error {
	if auditor == nil {
		return nil
	}
	tenantID, ok := domain.TenantIDFromContext(ctx)
	if !ok || tenantID == "" {
		return response.NewAPIError(response.CodeTenantMissing, "tenant context required for audit", nil)
	}
	details := map[string]any{}
	for k, v := range extra {
		details[k] = v
	}
	if identifier != "" {
		details["identifier"] = identifier
	}
	eventID, err := mq.NewID()
	if err != nil {
		return response.NewAPIError(response.CodeStateUnavailable, "audit event ID unavailable", nil)
	}
	event := notify.AuditEvent{
		ID: eventID, TenantID: tenantID, ActorID: actorID, Action: "login",
		Resource: actorID, Outcome: outcome,
		IP: clientIP(req), UserAgent: req.UserAgent(), Details: details,
	}
	if err := auditor.Record(ctx, event); err != nil {
		slog.Warn("login audit persistence failed", "tenant", tenantID, "outcome", outcome, "error", err)
		return response.NewAPIError(response.CodeStateUnavailable, "audit event could not be persisted", nil)
	}
	return nil
}

func apiErrorCode(err error) string {
	var api *response.APIError
	if errors.As(err, &api) && api.Code != "" {
		return api.Code
	}
	return "internal"
}

func clientIP(req *http.Request) string {
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err == nil {
		return host
	}
	return req.RemoteAddr
}

func (r *Router) login(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx := req.Context()
	var in passwordLoginInput
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	tenantID, _ := domain.TenantIDFromContext(ctx)
	flow := passwordLogin{
		auth: r.auth, auditor: r.auditor, iss: r.sessionIss,
		issuer: r.issuer, secure: r.surface.CookieSecure(req),
	}
	result, delivery, err := flow.Run(ctx, tenantID, req, in)
	if err != nil {
		response.Fail(w, err)
		return
	}
	// 未接签发器（旧装配）时保持「只返回 user_id」的历史行为。
	if r.sessionIss == nil {
		// 不返回密码哈希。
		response.OK(w, map[string]any{
			"user_id":      result.User.ID,
			"needs_rehash": result.NeedsRehash,
		})
		return
	}
	writeLoginDelivery(w, delivery, nil)
}

func (r *Router) register(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx := req.Context()
	var in struct {
		Phone       string `json:"phone,omitempty"`
		Email       string `json:"email,omitempty"`
		Password    string `json:"password"`
		DisplayName string `json:"display_name,omitempty"`
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	u, err := r.auth.Register(ctx, usecase.RegisterInput{
		Phone: in.Phone, Email: in.Email, Password: in.Password, DisplayName: in.DisplayName,
	})
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.Created(w, map[string]any{"user_id": u.ID})
}

// forgotPassword 触发重置邮件。无论账号是否存在都返回统一成功文案，防账号枚举。
func (r *Router) forgotPassword(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx := req.Context()
	var in struct {
		Identifier string `json:"identifier"`
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	if strings.TrimSpace(in.Identifier) == "" {
		response.Fail(w, response.NewAPIError(response.CodeValidation, "identifier is required", nil))
		return
	}
	if r.passwordReset != nil {
		if err := r.passwordReset.RequestReset(ctx, in.Identifier); err != nil {
			response.Fail(w, err)
			return
		}
	}
	response.OK(w, map[string]string{"message": "如果账号存在，重置链接已发送"})
}

// resetPassword 消费一次性令牌并按租户密码策略改密，成功后撤销该用户全部 token 与会话。
func (r *Router) resetPassword(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx := req.Context()
	var in struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	if r.passwordReset == nil {
		response.Fail(w, response.NewAPIError(response.CodeInternal, "password reset is not configured", nil))
		return
	}
	if err := r.passwordReset.Reset(ctx, in.Token, in.Password); err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, map[string]string{"message": "密码已重置，请重新登录"})
}

func (r *Router) getCaptcha(c *gin.Context) {
	w, req := c.Writer, c.Request
	// 租户头由 surface 的路由策略统一校验；这里只生成挑战。
	id, answer, pngBytes, err := r.generator.Generate()
	if err != nil {
		response.Fail(w, err)
		return
	}
	if err := r.captchas.Save(req.Context(), id, answer, captcha.DefaultTTL); err != nil {
		response.Fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Captcha-ID", id)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pngBytes)
}

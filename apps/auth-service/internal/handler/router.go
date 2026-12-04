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
	"github.com/iam-platform/iam/apps/auth-service/internal/accountrecovery"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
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
	surface    *httpsurface.Surface
	auth       *usecase.AuthUsecase
	generator  *captcha.Generator
	captchas   captcha.Store
	recovery   *accountrecovery.Service
	mfa        mfaVerifier
	mfaSubject mfaSubjectResolver
	// needs_mfa 路径：待完成事务存储 + 会话签发 seam。
	challenges mfachallenge.Store
	sessionIss *sessionissue.Issuer
	// completion 是 MFA 完成的唯一状态机；由现有依赖惰性构造，装配无需新增 seam。
	completionModule *mfaComplete
	limiter          *ratelimit.Limiter
	// auditor 记录登录成功/失败的持久审计事实；生产由 outbox.Writer 支撑。
	auditor *notify.Auditor
	// issuer 是 SSO 关闭时返回的授权 URL 的根地址（未注入时退化为相对 URL）。
	issuer string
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

// SetRecovery 注入找回密码服务；未注入时端点保持占位行为，向后兼容。
func (r *Router) SetRecovery(svc *accountrecovery.Service) { r.recovery = svc }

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
	// Surface 是装配层构造的唯一 HTTP surface；登录模块只把端点声明挂到它上面，
	// 不再自建 surface 或持有请求级策略。
	Surface    *httpsurface.Surface
	Auth       *usecase.AuthUsecase
	Generator  *captcha.Generator
	Captchas   captcha.Store
	Limiter    *ratelimit.Limiter
	Issuer     string
	Auditor    *notify.Auditor
	Recovery   *accountrecovery.Service
	MFA        mfaVerifier
	MFASubject mfaSubjectResolver
	Challenges mfachallenge.Store
	SessionIss *sessionissue.Issuer
}

// NewRouterWithDeps constructs the whole module in one call.
func NewRouterWithDeps(deps RouterDeps) *Router {
	if deps.Auth == nil || deps.Limiter == nil || deps.Challenges == nil || deps.SessionIss == nil || deps.Surface == nil {
		panic("handler: incomplete login module dependencies")
	}
	gin.SetMode(gin.ReleaseMode)
	r := &Router{
		surface: deps.Surface,
		auth:    deps.Auth, generator: deps.Generator,
		captchas: deps.Captchas, limiter: deps.Limiter,
		issuer: deps.Issuer, auditor: deps.Auditor,
		recovery: deps.Recovery, mfa: deps.MFA, mfaSubject: deps.MFASubject,
		challenges: deps.Challenges, sessionIss: deps.SessionIss,
	}
	r.routesOn(deps.Surface)
	return r
}

// NewRouter 为独立测试构造登录模块，自建一个 Surface。生产装配走
// NewRouterWithDeps：Surface 由 Build 唯一构造后注入，所有模块共享它。
func NewRouter(auth *usecase.AuthUsecase, generator *captcha.Generator,
	captchas captcha.Store, limiter *ratelimit.Limiter) *Router {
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

// Mount 把同一组端点声明挂到组合 surface 的 route table 上。装配层构造的 Surface
// 与构造期传入的是同一实例时，构造已完成注册，这里直接返回，避免 gin 重复注册 panic。
func (r *Router) Mount(s *httpsurface.Surface) {
	if s == nil || s == r.surface {
		return
	}
	r.surface = s
	r.routesOn(s)
}

func (r *Router) routes() { r.routesOn(r.surface) }

func (r *Router) routesOn(s *httpsurface.Surface) {
	s.Routes(
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/auth/login",
			Tenant: httpsurface.TenantHeader, Middlewares: []gin.HandlerFunc{r.limit("login")}, Handler: r.login},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/auth/register",
			Tenant: httpsurface.TenantHeader, Middlewares: []gin.HandlerFunc{r.limit("register")}, Handler: r.register},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/auth/forgot-password",
			Tenant: httpsurface.TenantHeader, Middlewares: []gin.HandlerFunc{r.limit("recovery_ip")}, Handler: r.forgotPassword},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/auth/reset-password",
			Tenant: httpsurface.TenantHeader, Middlewares: []gin.HandlerFunc{r.limit("reset")}, Handler: r.resetPassword},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/auth/email-verification",
			Tenant: httpsurface.TenantHeader, Middlewares: []gin.HandlerFunc{r.limit("email_verify")}, Handler: r.verifyEmail},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/auth/email-verification/resend",
			Tenant: httpsurface.TenantHeader, Middlewares: []gin.HandlerFunc{r.limit("recovery_ip")}, Handler: r.resendEmailVerification},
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
		auth: r.auth, auditor: r.auditor, iss: r.sessionIss, recovery: r.recovery,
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
	// 注册后立即发验证邮件；发信失败不回滚已创建的账号（异步投递可重试），
	// 账号也可能通过 resend 端点补发。
	tenantID, _ := domain.TenantIDFromContext(ctx)
	if r.recovery != nil && u.Email != "" {
		if verr := r.recovery.RequestVerification(ctx, tenantID, u.ID, u.Email); verr != nil {
			slog.Warn("registration verification delivery failed", "user", u.ID, "error", verr)
		}
	}
	response.Created(w, map[string]any{"user_id": u.ID})
}

// verifyEmail 消费邮箱验证令牌，把用户邮箱标记为已验证。
func (r *Router) verifyEmail(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx := req.Context()
	var in struct {
		Token string `json:"token"`
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	if strings.TrimSpace(in.Token) == "" {
		response.Fail(w, response.NewAPIError(response.CodeValidation, "token is required", nil))
		return
	}
	if r.recovery == nil {
		response.Fail(w, response.NewAPIError(response.CodeInternal, "account recovery is not configured", nil))
		return
	}
	if err := r.recovery.VerifyEmail(ctx, in.Token); err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, map[string]string{"message": "邮箱已验证"})
}

// resendEmailVerification 重发验证邮件；响应恒定，防账号枚举。
func (r *Router) resendEmailVerification(c *gin.Context) {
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
	if r.recovery != nil {
		if err := r.recovery.ResendVerification(ctx, in.Identifier); err != nil {
			response.Fail(w, err)
			return
		}
	}
	response.OK(w, map[string]string{"message": "如果账号存在且邮箱未验证，验证链接已发送"})
}

// forgotPassword 触发重置邮件。无论账号是否存在都返回统一成功文案，防账号枚举。
func (r *Router) forgotPassword(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx := req.Context()
	var in struct {
		Identifier  string `json:"identifier"`
		CaptchaID   string `json:"captcha_id"`
		CaptchaMode string `json:"captcha_mode,omitempty"`
		CaptchaText string `json:"captcha_answer,omitempty"`
		CaptchaX    int    `json:"captcha_x,omitempty"`
		CaptchaY    int    `json:"captcha_y,omitempty"`
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	if strings.TrimSpace(in.Identifier) == "" {
		response.Fail(w, response.NewAPIError(response.CodeValidation, "identifier is required", nil))
		return
	}
	if r.recovery != nil {
		if err := r.recovery.RequestReset(ctx, accountrecovery.ResetRequest{
			Identifier: in.Identifier,
			Captcha: captcha.Input{
				ID: in.CaptchaID, Text: in.CaptchaText, X: in.CaptchaX, Y: in.CaptchaY,
			},
		}); err != nil {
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
	if r.recovery == nil {
		response.Fail(w, response.NewAPIError(response.CodeInternal, "password reset is not configured", nil))
		return
	}
	if err := r.recovery.Reset(ctx, in.Token, in.Password); err != nil {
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

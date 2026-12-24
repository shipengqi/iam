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
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/terms"
)

// RecoveryService 是登录链路所需的账号恢复 seam；只声明端点实际调用的能力。
type RecoveryService interface {
	RequestReset(context.Context, accountrecovery.ResetRequest) error
	RequestVerification(context.Context, string, string, string) error
	ResendVerification(context.Context, accountrecovery.ResendRequest) error
	VerifyEmail(context.Context, string) error
	Reset(context.Context, string, string) error
}

// Router 注册认证端点（基于 Gin）。
type Router struct {
	surface    *httpsurface.Surface
	auth       *usecase.AuthUsecase
	recovery   RecoveryService
	mfa        MFAVerifier
	mfaSubject MFASubjectResolver
	// needs_mfa 路径：待完成事务存储 + 会话签发 seam。
	challenges mfachallenge.Store
	sessionIss *sessionissue.Issuer
	// completionModule 是 MFA 完成的唯一状态机；构造期装配完成，请求期只读。
	completionModule *mfaComplete
	limiter          *ratelimit.Limiter
	// auditor 记录登录成功/失败的持久审计事实；生产由 outbox.Writer 支撑。
	auditor *notify.Auditor
	// terms 是条款同意规则；生产与 OIDC 路由共享同一实例。
	terms *terms.Service
	// issuer 是 SSO 关闭时返回的授权 URL 的根地址（未注入时退化为相对 URL）。
	issuer string
}

// limit 返回指定 scope 的限流中间件。限流器是构造必需依赖，注册路由时已捕获；
// 不存在「先注册 no-op、后 SetLimiter」的装配顺序。
func (r *Router) limit(scope string) gin.HandlerFunc {
	return r.limiter.Middleware(scope)
}

// RouterDeps is the complete interface of the login module. Every seam the
// handlers read is supplied in one literal; there is no post-construction
// injection and no "unconfigured" downgrade path.
type RouterDeps struct {
	// Surface 是装配层构造的唯一 HTTP surface；登录模块只把端点声明挂到它上面，
	// 不再自建 surface 或持有请求级策略。
	Surface    *httpsurface.Surface
	Auth       *usecase.AuthUsecase
	Limiter    *ratelimit.Limiter
	Issuer     string
	Auditor    *notify.Auditor
	Recovery   RecoveryService
	MFA        MFAVerifier
	MFASubject MFASubjectResolver
	Challenges mfachallenge.Store
	SessionIss *sessionissue.Issuer
	Terms      *terms.Service
}

// NewRouter constructs the whole login module in one call. A missing adapter
// fails at the construction site rather than silently disabling an endpoint.
func NewRouter(deps RouterDeps) *Router {
	if deps.Surface == nil || deps.Auth == nil || deps.Limiter == nil ||
		deps.Auditor == nil || deps.Recovery == nil || deps.MFA == nil ||
		deps.MFASubject == nil || deps.Challenges == nil || deps.SessionIss == nil {
		panic("handler: incomplete login module dependencies")
	}
	gin.SetMode(gin.ReleaseMode)
	termsService := deps.Terms
	if termsService == nil {
		termsService = terms.New(terms.NewMemoryStore())
	}
	r := &Router{
		surface: deps.Surface,
		terms:   termsService,
		auth:    deps.Auth, limiter: deps.Limiter,
		issuer: deps.Issuer, auditor: deps.Auditor,
		recovery: deps.Recovery, mfa: deps.MFA, mfaSubject: deps.MFASubject,
		challenges: deps.Challenges, sessionIss: deps.SessionIss,
	}
	// 复用 AuthUsecase 持有的唯一 authcompletion.Module 并注入持久审计，
	// 不再构造第二份完成模块；状态机不持有 surface，Mount 时无需重建。
	deps.Auth.Completion().WithAuditor(deps.Auditor)
	r.completionModule = newMFAComplete(deps.Auth.Completion(), deps.MFA, deps.Challenges,
		deps.SessionIss, deps.Issuer)
	r.routesOn(deps.Surface)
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
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/auth/mfa/verify",
			Middlewares: []gin.HandlerFunc{r.limit("login")}, Handler: r.verifyMfa},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/auth/mfa/enroll", Handler: r.enrollMfa},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/auth/mfa/confirm",
			Middlewares: []gin.HandlerFunc{r.limit("login")}, Handler: r.confirmMfa},
		httpsurface.Route{Method: http.MethodGet, Path: "/api/v1/auth/mfa/status", Handler: r.mfaStatus},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/auth/mfa/disable",
			Middlewares: []gin.HandlerFunc{r.limit("login")}, Handler: r.disableMfa},
		httpsurface.Route{Method: http.MethodDelete, Path: "/api/v1/auth/mfa/totp",
			Middlewares: []gin.HandlerFunc{r.limit("login")}, Handler: r.disableMfa},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/auth/mfa/recovery-codes/regenerate",
			Middlewares: []gin.HandlerFunc{r.limit("login")}, Handler: r.regenerateRecoveryCodes},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/auth/password/change",
			Middlewares: []gin.HandlerFunc{r.limit("login")}, Handler: r.changePassword},
		httpsurface.Route{Method: http.MethodGet, Path: "/api/v1/terms/active",
			Tenant: httpsurface.TenantHeader, Handler: r.termsActive},
	)
}

// auditLogin writes the durable login fact. A failing writer fails the request
// closed; construction guarantees an auditor is present.
func (r *Router) auditLogin(ctx context.Context, actorID, identifier, outcome string,
	req *http.Request, extra map[string]any) error {
	return recordLoginAudit(ctx, r.auditor, actorID, identifier, outcome, req, extra)
}

func recordLoginAudit(ctx context.Context, auditor *notify.Auditor, actorID, identifier, outcome string,
	req *http.Request, extra map[string]any) error {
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
		IP: clientIPFromContext(ctx, req), UserAgent: req.UserAgent(), Details: details,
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

func clientIPFromContext(ctx context.Context, req *http.Request) string {
	if ip := sso.DeviceFromContext(ctx).IP; ip != "" {
		return ip
	}
	return clientIP(req)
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
	_, delivery, err := flow.Run(ctx, tenantID, req, in)
	if err != nil {
		response.Fail(w, err)
		return
	}
	writeLoginDelivery(w, delivery, nil)
}

func (r *Router) register(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx := req.Context()
	var in struct {
		Phone           string   `json:"phone,omitempty"`
		Email           string   `json:"email,omitempty"`
		Password        string   `json:"password"`
		DisplayName     string   `json:"display_name,omitempty"`
		TermsVersionIDs []string `json:"terms_version_ids,omitempty"`
		CaptchaWire
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	u, err := r.auth.Register(ctx, usecase.RegisterInput{
		Phone: in.Phone, Email: in.Email, Password: in.Password, DisplayName: in.DisplayName,
		TermsVersionIDs: in.TermsVersionIDs, TermsIP: c.ClientIP(), TermsUserAgent: req.UserAgent(),
		Captcha: in.CaptchaWire.Input(),
	})
	if err != nil {
		response.Fail(w, err)
		return
	}
	// 注册后立即发验证邮件；发信失败不回滚已创建的账号（异步投递可重试），
	// 账号也可能通过 resend 端点补发。
	tenantID, _ := domain.TenantIDFromContext(ctx)
	if u.Email != "" {
		if verr := r.recovery.RequestVerification(ctx, tenantID, u.ID, u.Email); verr != nil {
			slog.Warn("registration verification delivery failed", "user", u.ID, "error", verr)
		}
	}
	response.Created(w, map[string]any{"user_id": u.ID})
}

// termsActive 返回当前租户生效的条款版本。只读已发布版本，内容哈希供
// 前端校验展示内容未被篡改；租户头缺失由 surface 前置拒绝。
func (r *Router) termsActive(c *gin.Context) {
	versions, err := r.terms.ActiveVersions(c.Request.Context(), tenantIDFromRequest(c.Request))
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]any{"versions": versions})
}

func tenantIDFromRequest(req *http.Request) string {
	return strings.TrimSpace(req.Header.Get("X-Tenant-ID"))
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
		CaptchaWire
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	if strings.TrimSpace(in.Identifier) == "" {
		response.Fail(w, response.NewAPIError(response.CodeValidation, "identifier is required", nil))
		return
	}
	if err := r.recovery.ResendVerification(ctx, accountrecovery.ResendRequest{
		Identifier: in.Identifier, Captcha: in.CaptchaWire.Input(),
	}); err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, map[string]string{"message": "如果账号存在且邮箱未验证，验证链接已发送"})
}

// forgotPassword 触发重置邮件。无论账号是否存在都返回统一成功文案，防账号枚举。
func (r *Router) forgotPassword(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx := req.Context()
	var in struct {
		Identifier string `json:"identifier"`
		CaptchaWire
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	if strings.TrimSpace(in.Identifier) == "" {
		response.Fail(w, response.NewAPIError(response.CodeValidation, "identifier is required", nil))
		return
	}
	if err := r.recovery.RequestReset(ctx, accountrecovery.ResetRequest{
		Identifier: in.Identifier, Captcha: in.CaptchaWire.Input(),
	}); err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, map[string]string{"message": "如果账号存在，重置链接已发送"})
}

// resetPassword 消费一次性令牌并按租户密码策略改密，成功后撤销该用户全部 token 与会话。
type passwordChanger interface {
	ChangePassword(ctx context.Context, tenantID, userID, currentPassword, newPassword string) (*domain.User, error)
}

// changePassword 是用户自助改密端点：要求当前有效 SSO 会话与旧密码确认，
// 改密递增 credential_version 作废其它设备会话，并用新代际重签当前浏览器会话。
func (r *Router) changePassword(c *gin.Context) {
	w, req := c.Writer, c.Request
	subject, apiErr := r.mfaSubject.Resolve(req, SubjectSessionOnly)
	if apiErr != nil {
		response.Fail(w, apiErr)
		return
	}
	if subject.Session == nil {
		response.Fail(w, response.NewAPIError(response.CodeUnauthorized, "SSO session required", nil))
		return
	}
	var in struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	if err := r.stepUpBudget(req.Context(), subject.TenantID, subject.UserID); err != nil {
		response.Fail(w, err)
		return
	}
	changer, ok := r.recovery.(passwordChanger)
	if !ok {
		response.Fail(w, response.NewAPIError(response.CodeStateUnavailable, "password change is unavailable", nil))
		return
	}
	ctx := withRequestDevice(domain.WithTenant(req.Context(), subject.TenantID), req)
	if _, err := changer.ChangePassword(ctx, subject.TenantID, subject.UserID, in.CurrentPassword, in.NewPassword); err != nil {
		response.Fail(w, err)
		return
	}
	// 用递增后的凭据代际重签当前会话，避免当前浏览器立刻 401，同时其它旧会话继续失效。
	reissued, err := r.completionModule.ReissueSession(ctx, subject.TenantID, subject.UserID,
		subject.Session.AuthContext(), true, r.surface.CookieSecure(req))
	if r.failComplete(w, err) {
		return
	}
	writeReissuedSession(w, reissued, map[string]any{"changed": true})
}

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
	if err := r.recovery.Reset(ctx, in.Token, in.Password); err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, map[string]string{"message": "密码已重置，请重新登录"})
}

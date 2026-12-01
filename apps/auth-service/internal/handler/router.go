// Package handler 提供认证面 HTTP 端点。
package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/passwordreset"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// Router 注册认证端点（基于 Gin）。
type Router struct {
	engine        *gin.Engine
	auth          *usecase.AuthUsecase
	generator     *captcha.Generator
	captchas      captcha.Store
	passwordReset *passwordreset.Service
	mfa           mfaVerifier
	mfaSubject    mfaSubjectResolver
	// needs_mfa 路径：待完成事务存储 + 会话签发 seam。
	challenges mfachallenge.Store
	sessionIss *sessionissue.Issuer
	limiter    *ratelimit.Limiter
	// issuer 是 SSO 关闭时返回的授权 URL 的根地址（未注入时退化为相对 URL）。
	issuer string
}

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

func NewRouter(auth *usecase.AuthUsecase, generator *captcha.Generator, captchas captcha.Store,
	limiter *ratelimit.Limiter) *Router {
	if limiter == nil {
		panic("handler: rate limiter is required")
	}
	gin.SetMode(gin.ReleaseMode)
	r := &Router{
		engine: gin.New(), auth: auth,
		generator: generator, captchas: captchas, limiter: limiter,
	}
	r.engine.Use(gin.Recovery())
	r.routes()
	return r
}

// ServeHTTP 委托给 gin.Engine（gin.Engine 实现 http.Handler，测试可直接用 httptest）。
func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) { r.engine.ServeHTTP(w, req) }

func (r *Router) routes() {
	r.engine.POST("/api/v1/auth/login", r.limit("login"), r.login)
	r.engine.POST("/api/v1/auth/register", r.limit("register"), r.register)
	r.engine.POST("/api/v1/auth/forgot-password", r.forgotPassword)
	r.engine.POST("/api/v1/auth/reset-password", r.limit("reset"), r.resetPassword)
	r.engine.POST("/api/v1/auth/mfa/verify", r.verifyMfa)
	r.engine.POST("/api/v1/auth/mfa/enroll", r.enrollMfa)
	r.engine.POST("/api/v1/auth/mfa/confirm", r.limit("login"), r.confirmMfa)
	r.engine.GET("/api/v1/auth/captcha", r.limit("captcha"), r.getCaptcha)
}

func (r *Router) tenantContext(req *http.Request) (context.Context, error) {
	tid := strings.TrimSpace(req.Header.Get("X-Tenant-ID"))
	if tid == "" {
		return nil, response.NewAPIError(response.CodeTenantMissing, "X-Tenant-ID header is required", nil)
	}
	return domain.WithTenant(req.Context(), tid), nil
}

func decodeJSON(req *http.Request, dst any) error {
	dec := json.NewDecoder(req.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return response.NewAPIError(response.CodeValidation, "invalid JSON body", nil)
	}
	return nil
}

func (r *Router) login(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	var in struct {
		Identifier    string        `json:"identifier"`
		Password      string        `json:"password"`
		CaptchaID     string        `json:"captcha_id,omitempty"`
		CaptchaMode   string        `json:"captcha_mode,omitempty"`
		CaptchaAns    string        `json:"captcha_answer,omitempty"`
		CaptchaX      int           `json:"captcha_x,omitempty"`
		CaptchaY      int           `json:"captcha_y,omitempty"`
		Authorization *authzBinding `json:"authorization,omitempty"`
	}
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	result, err := r.auth.Login(ctx, usecase.LoginInput{
		Identifier: in.Identifier, Password: in.Password,
		CaptchaID: in.CaptchaID, CaptchaMode: in.CaptchaMode,
		CaptchaAns: in.CaptchaAns, CaptchaX: in.CaptchaX, CaptchaY: in.CaptchaY,
		Authorization: in.Authorization.toBinding(),
	})
	if err != nil {
		response.Fail(w, err)
		return
	}
	// 认证已完成：交付凭据。SSO 开启 → 会话；关闭 → 只服务本次授权的事务。
	// 未接签发器（旧装配）时保持「只返回 user_id」的历史行为。
	if r.sessionIss != nil {
		tenantID, _ := domain.TenantIDFromContext(ctx)
		delivery, err := deliverLogin(ctx, r.sessionIss, tenantID, result.Context,
			in.Authorization.toBinding(), r.issuer, req.TLS != nil)
		if err != nil {
			response.Fail(w, err)
			return
		}
		writeLoginDelivery(w, delivery, nil)
		return
	}
	// 不返回密码哈希。
	response.OK(w, map[string]any{
		"user_id":      result.User.ID,
		"needs_rehash": result.NeedsRehash,
	})
}

func (r *Router) register(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	var in struct {
		Phone       string `json:"phone,omitempty"`
		Email       string `json:"email,omitempty"`
		Password    string `json:"password"`
		DisplayName string `json:"display_name,omitempty"`
	}
	if err := decodeJSON(req, &in); err != nil {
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
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	var in struct {
		Identifier string `json:"identifier"`
	}
	if err := decodeJSON(req, &in); err != nil {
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
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	var in struct {
		Token    string `json:"token"`
		Password string `json:"password"`
	}
	if err := decodeJSON(req, &in); err != nil {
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
	// 验证码不依赖租户数据，但为统一审计仍要求租户头。
	if _, err := r.tenantContext(req); err != nil {
		response.Fail(w, err)
		return
	}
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

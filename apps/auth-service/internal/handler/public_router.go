package handler

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
)

// PublicRouter 提供托管页面启动时需要读取的公开只读端点。
// 这些端点不返回任何用户数据，仅返回租户白标与策略。
type PublicRouter struct {
	surface *httpsurface.Surface
	brands  tenantbranding.Reader
}

// NewPublicRouter 为独立测试构造公开只读路由，自建一个带准入的 Surface。
// 生产装配由 Build 统一构造 Surface 并通过 Mount 挂入本模块的端点声明。
// admission 与 brands 都是必需依赖：nil 属装配错误，启动期 panic；
// 策略或品牌读不到就 503，不返回默认事实冒充成功。
func NewPublicRouter(admission tenantadmission.TenantAdmission, brands tenantbranding.Reader) *PublicRouter {
	tenantadmission.MustAdmission(admission)
	if brands == nil {
		panic("public router: branding reader is required")
	}
	gin.SetMode(gin.ReleaseMode)
	r := &PublicRouter{
		surface: httpsurface.New(httpsurface.Deps{Admission: admission}),
		brands:  brands,
	}
	r.routes()
	return r
}

func (r *PublicRouter) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.surface.ServeHTTP(w, req)
}

func (r *PublicRouter) Mount(s *httpsurface.Surface) {
	if s == nil || s == r.surface {
		return
	}
	r.surface = s
	r.routesOn(s)
}

func (r *PublicRouter) routes() { r.routesOn(r.surface) }

func (r *PublicRouter) routesOn(s *httpsurface.Surface) {
	s.Routes(
		httpsurface.Route{Method: http.MethodGet, Path: "/api/v1/public/tenants/:tenant/branding",
			Tenant: httpsurface.TenantPathParam, TenantParam: "tenant", Handler: r.branding},
		httpsurface.Route{Method: http.MethodGet, Path: "/api/v1/public/tenants/:tenant/config",
			Tenant: httpsurface.TenantPathParam, TenantParam: "tenant", Handler: r.config},
	)
}

func (r *PublicRouter) branding(c *gin.Context) {
	tenantID := r.surface.TenantID(c.Request)
	brand, err := r.brands.Published(c.Request.Context(), tenantID)
	if err != nil {
		// DB 故障或已发布配置损坏不能被当成「租户没配品牌」。
		response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable,
			"branding state unavailable", nil))
		return
	}
	response.OK(c.Writer, brand)
}

func (r *PublicRouter) config(c *gin.Context) {
	tenantID := r.surface.TenantID(c.Request)
	// 策略唯一来源是已准入上下文：读不到就 503，不再吞错返回默认策略。
	adm, err := r.surface.Admit(c.Request.Context(), tenantID)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	cfg := adm.Config()
	response.OK(c.Writer, map[string]any{
		"auth": map[string]any{
			"sso_enabled":            cfg.Auth.SSOEnabled,
			"allow_register":         cfg.Auth.AllowRegister,
			"captcha_mode":           cfg.Auth.CaptchaMode,
			"require_mfa":            cfg.Auth.RequireMFA,
			"require_verified_email": cfg.Auth.RequireVerifiedEmail,
			"features":               cfg.Auth.Features,
		},
		"password": map[string]any{
			"min_length":     cfg.Password.MinLength,
			"max_length":     cfg.Password.MaxLength,
			"require_upper":  cfg.Password.RequireUpper,
			"require_lower":  cfg.Password.RequireLower,
			"require_digit":  cfg.Password.RequireDigit,
			"require_symbol": cfg.Password.RequireSymbol,
		},
		"login": map[string]any{
			"captcha_after": cfg.Login.CaptchaAfter,
			"max_failures":  cfg.Login.MaxFailures,
		},
	})
}

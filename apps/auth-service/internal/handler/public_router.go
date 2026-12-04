package handler

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// BrandingView 是公开品牌配置视图，字段与 docs/ARCHITECTURE.md §4.1 一致。
type BrandingView struct {
	TenantID         string   `json:"tenantId"`
	ProductName      string   `json:"productName"`
	OrganizationName string   `json:"organizationName"`
	LogoURL          string   `json:"logoUrl,omitempty"`
	FaviconURL       string   `json:"faviconUrl,omitempty"`
	Copyright        string   `json:"copyright"`
	PrimaryColor     string   `json:"primaryColor"`
	Locale           []string `json:"locale,omitempty"`
	Login            any      `json:"login,omitempty"`
}

// PublicRouter 提供托管页面启动时需要读取的公开只读端点。
// 这些端点不返回任何用户数据，仅返回租户白标与策略。
type PublicRouter struct {
	surface *httpsurface.Surface
	store   *db.Store
}

// NewPublicRouter 为独立测试构造公开只读路由，自建一个带准入的 Surface。
// 生产装配由 Build 统一构造 Surface 并通过 Mount 挂入本模块的端点声明。
// admission 是必需依赖：nil 属装配错误，启动期 panic；策略读不到就 503。
func NewPublicRouter(admission tenantadmission.TenantAdmission, store *db.Store) *PublicRouter {
	tenantadmission.MustAdmission(admission)
	gin.SetMode(gin.ReleaseMode)
	r := &PublicRouter{
		surface: httpsurface.New(httpsurface.Deps{Admission: admission}),
		store:   store,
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
	view := defaultBranding(tenantID)
	if r.store != nil {
		// 租户来自 URL 路径：显式注入上下文后走 TenantOf，表限定由 module 生成，
		// 公共只读端点不再手写 tenant_id 条件。
		tenantCtx := domain.WithTenant(c.Request.Context(), tenantID)
		spec, specErr := db.TenantOf(tenantCtx, "tenant_brandings")
		if specErr == nil {
			handle, queryErr := r.store.Query(tenantCtx, spec)
			if queryErr == nil {
				var row domain.TenantBranding
				err := handle.Where("published_at IS NOT NULL").
					Order("version DESC").First(&row).Error
				if err == nil && strings.TrimSpace(row.ConfigJSON) != "" {
					var parsed BrandingView
					if jsonErr := json.Unmarshal([]byte(row.ConfigJSON), &parsed); jsonErr == nil {
						parsed.TenantID = tenantID
						if parsed.ProductName == "" {
							parsed.ProductName = view.ProductName
						}
						if parsed.OrganizationName == "" {
							parsed.OrganizationName = view.OrganizationName
						}
						if parsed.Copyright == "" {
							parsed.Copyright = view.Copyright
						}
						if parsed.PrimaryColor == "" {
							parsed.PrimaryColor = view.PrimaryColor
						}
						view = parsed
					}
				}
			}
		}
		// 未发布、spec 失败或 DB 故障时均用默认品牌，不阻断登录页。
	}
	response.OK(c.Writer, view)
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

func defaultBranding(tenantID string) BrandingView {
	return BrandingView{
		TenantID:         tenantID,
		ProductName:      "Workforce ID",
		OrganizationName: "IAM",
		Copyright:        "© 2026 IAM",
		PrimaryColor:     "#FFE3D6",
	}
}

package handler

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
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
	engine    *gin.Engine
	configs   usecase.ConfigReader
	store     *db.Store
	admission tenantadmission.TenantAdmission
}

func NewPublicRouter(configs usecase.ConfigReader, store *db.Store) *PublicRouter {
	gin.SetMode(gin.ReleaseMode)
	r := &PublicRouter{engine: gin.New(), configs: configs, store: store}
	r.engine.Use(gin.Recovery())
	r.routes()
	return r
}

// SetAdmission 注入租户准入 seam：只读配置路由随底层 fail-closed。
func (r *PublicRouter) SetAdmission(a tenantadmission.TenantAdmission) { r.admission = a }

func (r *PublicRouter) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.engine.ServeHTTP(w, req)
}

func (r *PublicRouter) routes() {
	r.engine.GET("/api/v1/public/tenants/:tenant/branding", r.branding)
	r.engine.GET("/api/v1/public/tenants/:tenant/config", r.config)
}

func (r *PublicRouter) branding(c *gin.Context) {
	tenantID := strings.TrimSpace(c.Param("tenant"))
	if tenantID == "" {
		response.Fail(c.Writer, response.NewAPIError(response.CodeValidation, "tenant is required", nil))
		return
	}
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
	tenantID := strings.TrimSpace(c.Param("tenant"))
	if tenantID == "" {
		response.Fail(c.Writer, response.NewAPIError(response.CodeValidation, "tenant is required", nil))
		return
	}
	cfg := domain.DefaultTenantConfig()
	if r.admission != nil {
		adm, err := r.admission.Admit(c.Request.Context(), tenantID)
		if err != nil {
			// 无法确认租户状态时不返回任何策略，随底层 fail-closed。
			response.Fail(c.Writer, err)
			return
		}
		cfg = adm.Config()
	} else if r.configs != nil {
		if loaded, err := r.configs.GetConfig(c.Request.Context(), tenantID); err == nil {
			cfg = loaded
		}
	}
	response.OK(c.Writer, map[string]any{
		"auth": map[string]any{
			"sso_enabled":    cfg.Auth.SSOEnabled,
			"allow_register": cfg.Auth.AllowRegister,
			"captcha_mode":   cfg.Auth.CaptchaMode,
			"require_mfa":    cfg.Auth.RequireMFA,
			"features":       cfg.Auth.Features,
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

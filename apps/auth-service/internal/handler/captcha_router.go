package handler

import (
	"context"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// CaptchaRouter 提供双模式验证码端点：image（字符图片）/ behavior（点选行为）。
// 租户通过 AuthPolicy.CaptchaMode 配置默认模式；前端可用 ?mode= 覆盖。
type CaptchaRouter struct {
	engine    *gin.Engine
	image     *captcha.ImageGenerator
	behavior  *captcha.BehaviorGenerator
	configs   usecase.ConfigReader
	admission tenantadmission.TenantAdmission
}

func NewCaptchaRouter(store captcha.Store, configs usecase.ConfigReader) *CaptchaRouter {
	ttl := captcha.DefaultTTL
	r := &CaptchaRouter{
		engine:   gin.New(),
		image:    captcha.NewImageGenerator(store, ttl),
		behavior: captcha.NewBehaviorGenerator(store, ttl),
		configs:  configs,
	}
	r.routes()
	return r
}

// SetAdmission 注入租户准入 seam：只读配置路由随底层 fail-closed。
func (r *CaptchaRouter) SetAdmission(a tenantadmission.TenantAdmission) { r.admission = a }

func (r *CaptchaRouter) ServeHTTP(w http.ResponseWriter, req *http.Request) { r.engine.ServeHTTP(w, req) }

func (r *CaptchaRouter) routes() {
	r.engine.GET("/api/v1/captcha", r.generate)
	r.engine.POST("/api/v1/captcha/verify", r.verify)
}

func (r *CaptchaRouter) modeFor(ctx context.Context, req *http.Request) captcha.Mode {
	// 前端显式指定优先
	if m := strings.TrimSpace(req.URL.Query().Get("mode")); m != "" {
		return captcha.ParseMode(m)
	}
	tid, _ := domain.TenantIDFromContext(ctx)
	if r.admission != nil {
		adm, err := r.admission.Admit(ctx, tid)
		if err == nil {
			return captcha.ParseMode(adm.Config().Auth.CaptchaMode)
		}
		// 无法确认租户状态时退到最保守的图形验证码，绝不放行行为模式。
		return captcha.ModeImage
	}
	if r.configs != nil {
		if cfg, err := r.configs.GetConfig(ctx, tid); err == nil {
			return captcha.ParseMode(cfg.Auth.CaptchaMode)
		}
	}
	return captcha.ModeImage
}

func (r *CaptchaRouter) generate(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx := req.Context()
	tid := strings.TrimSpace(req.Header.Get("X-Tenant-ID"))
	if tid == "" {
		response.Fail(w, response.NewAPIError(response.CodeTenantMissing, "X-Tenant-ID header is required", nil))
		return
	}
	ctx = domain.WithTenant(ctx, tid)
	mode := r.modeFor(ctx, req)

	var ch *captcha.Challenge
	var err error
	if mode == captcha.ModeBehavior {
		ch, err = r.behavior.Generate()
	} else {
		ch, err = r.image.Generate()
	}
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, ch)
}

func (r *CaptchaRouter) verify(c *gin.Context) {
	w, req := c.Writer, c.Request
	tid := strings.TrimSpace(req.Header.Get("X-Tenant-ID"))
	if tid == "" {
		response.Fail(w, response.NewAPIError(response.CodeTenantMissing, "X-Tenant-ID header is required", nil))
		return
	}
	var in struct {
		ID   string `json:"id"`
		Mode string `json:"mode"`
		Text string `json:"text,omitempty"`
		X    int    `json:"x,omitempty"`
		Y    int    `json:"y,omitempty"`
	}
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	if in.ID == "" {
		response.Fail(w, response.NewAPIError(response.CodeValidation, "id is required", nil))
		return
	}

	var ok bool
	var err error
	if captcha.ParseMode(in.Mode) == captcha.ModeBehavior {
		ok, err = r.behavior.Verify(in.ID, in.X, in.Y)
	} else {
		ok, err = r.image.Verify(in.ID, in.Text)
	}
	if err != nil {
		response.Fail(w, err)
		return
	}
	if !ok {
		response.Fail(w, response.NewAPIError(response.CodeValidation, "invalid captcha", nil))
		return
	}
	response.OK(w, map[string]bool{"valid": true})
}

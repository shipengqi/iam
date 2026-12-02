package handler

import (
	"context"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// CaptchaRouter 提供双模式验证码端点：image（字符图片）/ behavior（点选行为）。
// 租户通过 AuthPolicy.CaptchaMode 配置默认模式；前端可用 ?mode= 覆盖。
type CaptchaRouter struct {
	surface   *httpsurface.Surface
	image     *captcha.ImageGenerator
	behavior  *captcha.BehaviorGenerator
	admission tenantadmission.TenantAdmission
}

// NewCaptchaRouter 构造验证码路由。admission 是必需依赖：nil 属装配错误，启动期 panic。
// 与认证入口共用同一个 Service 实例，因此只读端点与登录看到的是同一份策略。
func NewCaptchaRouter(store captcha.Store, admission tenantadmission.TenantAdmission) *CaptchaRouter {
	ttl := captcha.DefaultTTL
	r := &CaptchaRouter{
		surface:   httpsurface.New(httpsurface.Deps{Admission: admission}),
		image:     captcha.NewImageGenerator(store, ttl),
		behavior:  captcha.NewBehaviorGenerator(store, ttl),
		admission: tenantadmission.MustAdmission(admission),
	}
	r.routes()
	return r
}

func (r *CaptchaRouter) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.surface.ServeHTTP(w, req)
}

func (r *CaptchaRouter) Mount(s *httpsurface.Surface) { r.routesOn(s) }

func (r *CaptchaRouter) HTTPDeps() httpsurface.Deps { return r.surface.Deps() }

func (r *CaptchaRouter) routes() { r.routesOn(r.surface) }

func (r *CaptchaRouter) routesOn(s *httpsurface.Surface) {
	s.Routes(
		httpsurface.Route{Method: http.MethodGet, Path: "/api/v1/captcha",
			Tenant: httpsurface.TenantHeader, Handler: r.generate},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/captcha/verify",
			Tenant: httpsurface.TenantHeader, Handler: r.verify},
	)
}

// modeFor 计算本次挑战的模式：先准入，再在已准入租户内做模式覆盖。
//
// 准入失败原样上抛（403/503），不再退到 ModeImage：降级会渲染出一个与租户真实
// 策略不符的表单，而同一时刻登录本身也已 503，可用性收益是假的。
// ?mode= 只是准入之后的模式覆盖，不构成绕过通道（不能跳过准入/地域判定）。
func (r *CaptchaRouter) modeFor(ctx context.Context, req *http.Request) (captcha.Mode, error) {
	// 准入先于一切分支。
	tid, _ := domain.TenantIDFromContext(ctx)
	adm, err := r.surface.Admit(ctx, tid)
	if err != nil {
		return "", err
	}
	// 准入后覆盖：前端显式指定优先。
	if m := strings.TrimSpace(req.URL.Query().Get("mode")); m != "" {
		return captcha.ParseMode(m), nil
	}
	return captcha.ParseMode(adm.Config().Auth.CaptchaMode), nil
}

func (r *CaptchaRouter) generate(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, _ := r.surface.TenantContext(req)
	mode, err := r.modeFor(ctx, req)
	if err != nil {
		response.Fail(w, err)
		return
	}

	var ch *captcha.Challenge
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
	var in struct {
		ID   string `json:"id"`
		Mode string `json:"mode"`
		Text string `json:"text,omitempty"`
		X    int    `json:"x,omitempty"`
		Y    int    `json:"y,omitempty"`
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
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

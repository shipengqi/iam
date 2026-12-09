package handler

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// CaptchaRouter 是 captcha module 的唯一 HTTP adapter：一个签发端点 +
// 一个校验端点，两者都先经租户准入与限流，mode 只从已准入配置读取。
type CaptchaRouter struct {
	surface   *httpsurface.Surface
	captchas  *captcha.Gate
	limiter   *ratelimit.Limiter
	admission tenantadmission.TenantAdmission
}

// NewCaptchaRouter 为独立测试构造验证码路由，自建一个带准入的 Surface。
// 生产装配由 Build 统一构造 Surface 并通过 Mount 挂入本模块的端点声明。
// admission 与 limiter 是必需依赖：nil 属装配错误，启动期 panic（fail-closed）。
func NewCaptchaRouter(gate *captcha.Gate, admission tenantadmission.TenantAdmission, limiter *ratelimit.Limiter) *CaptchaRouter {
	tenantadmission.MustAdmission(admission)
	if limiter == nil {
		panic("handler: captcha rate limiter is required")
	}
	if gate == nil {
		panic("handler: captcha gate is required")
	}
	r := &CaptchaRouter{
		surface:   httpsurface.New(httpsurface.Deps{Admission: admission}),
		captchas:  gate,
		limiter:   limiter,
		admission: admission,
	}
	r.routes()
	return r
}

func (r *CaptchaRouter) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.surface.ServeHTTP(w, req)
}

func (r *CaptchaRouter) Mount(s *httpsurface.Surface) {
	if s == nil || s == r.surface {
		return
	}
	r.surface = s
	r.routesOn(s)
}

func (r *CaptchaRouter) routes() { r.routesOn(r.surface) }

func (r *CaptchaRouter) limit(scope string) gin.HandlerFunc {
	return r.limiter.Middleware(scope)
}

func (r *CaptchaRouter) routesOn(s *httpsurface.Surface) {
	s.Routes(
		httpsurface.Route{Method: http.MethodGet, Path: "/api/v1/captcha",
			Tenant:      httpsurface.TenantHeader,
			Middlewares: []gin.HandlerFunc{r.limit("captcha")}, Handler: r.generate},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/captcha/verify",
			Tenant:      httpsurface.TenantHeader,
			Middlewares: []gin.HandlerFunc{r.limit("captcha")}, Handler: r.verify},
	)
}

// admit 是两条路径共用的唯一定价点：任何准入错误（403/503）原样上抛，
// 不存在「准入失败仍签发/校验」的降级分支。
func (r *CaptchaRouter) admit(ctx context.Context, tenantID string) (*tenantadmission.Admission, error) {
	return r.admission.Admit(ctx, tenantID)
}

func (r *CaptchaRouter) generate(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, tid := r.surface.TenantContext(req)
	adm, err := r.admit(ctx, tid)
	if err != nil {
		response.Fail(w, err)
		return
	}
	rawKind := req.URL.Query().Get("kind")
	if rawKind != string(captcha.KindImage) && rawKind != string(captcha.KindBehavior) {
		response.Fail(w, response.NewAPIError(response.CodeValidation,
			"kind must be image or behavior", nil))
		return
	}
	ch, err := r.captchas.Issue(ctx, adm, captcha.Kind(rawKind))
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, ch)
}

// verify 只消费一次挑战。校验种类由签发时固化的挑战记录决定，请求体不参与决策。
// 独立校验端点不授予登录，只回答「这张挑战的答案是否正确」，因此不绑定
// Required 的策略要求：want 为空，仍受启用状态约束。
func (r *CaptchaRouter) verify(c *gin.Context) {
	w, req := c.Writer, c.Request
	var in struct {
		ID     string              `json:"id"`
		Text   string              `json:"text,omitempty"`
		X      int                 `json:"x,omitempty"`
		Y      int                 `json:"y,omitempty"`
		Points []captchaPointInput `json:"points,omitempty"`
		// Angle 仅为 rotate 答案传输；校验方式由 captcha.Gate 从租户配置读取。
		Angle int `json:"angle,omitempty"`
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	ctx, tid := r.surface.TenantContext(req)
	adm, err := r.admit(ctx, tid)
	if err != nil {
		response.Fail(w, err)
		return
	}
	if err := r.captchas.Check(ctx, adm, nil, captcha.Input{
		ID: in.ID, Text: in.Text, X: in.X, Y: in.Y,
		Points: toCaptchaPoints(in.Points), Angle: in.Angle,
	}); err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, map[string]bool{"valid": true})
}

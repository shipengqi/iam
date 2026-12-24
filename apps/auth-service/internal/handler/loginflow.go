package handler

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// 两个别名让 handler 内部签名保持可读，同时只有 sessionissue/authtxn 能定义其语义。
type sessionTicket = sessionissue.Ticket
type authtxnBinding = authtxn.Binding

// captchaPointInput 是点选验证码的一次点击；Points 按用户点击顺序排列。
type captchaPointInput struct {
	X int `json:"x"`
	Y int `json:"y"`
}

// CaptchaWire 是注册/找回/重发入口共用的答案传输形状。kind 不在其中：
// 种类只由服务端签发时的记录决定。
type CaptchaWire struct {
	CaptchaID     string              `json:"captcha_id,omitempty"`
	CaptchaAns    string              `json:"captcha_answer,omitempty"`
	CaptchaX      int                 `json:"captcha_x,omitempty"`
	CaptchaY      int                 `json:"captcha_y,omitempty"`
	CaptchaPoints []captchaPointInput `json:"captcha_points,omitempty"`
	CaptchaAngle  int                 `json:"captcha_angle,omitempty"`
}

func (w CaptchaWire) Input() captcha.Input {
	return captcha.Input{
		ID: w.CaptchaID, Text: w.CaptchaAns, X: w.CaptchaX, Y: w.CaptchaY,
		Points: toCaptchaPoints(w.CaptchaPoints), Angle: w.CaptchaAngle,
	}
}

func toCaptchaPoints(in []captchaPointInput) []captcha.Point {
	if len(in) == 0 {
		return nil
	}
	points := make([]captcha.Point, 0, len(in))
	for _, p := range in {
		points = append(points, captcha.Point{X: p.X, Y: p.Y})
	}
	return points
}

// authzBinding 是请求体中的可选授权请求条件（SSO 关闭时完成本次授权必需）。
// 它必须与服务端在 /authorize 已校验过的参数一致，浏览器无法借此改投其他客户端。
type authzBinding struct {
	ClientID            string `json:"client_id"`
	RedirectURI         string `json:"redirect_uri"`
	ResponseType        string `json:"response_type,omitempty"`
	Scope               string `json:"scope,omitempty"`
	State               string `json:"state,omitempty"`
	Nonce               string `json:"nonce,omitempty"`
	CodeChallenge       string `json:"code_challenge"`
	CodeChallengeMethod string `json:"code_challenge_method"`
	Resource            string `json:"resource,omitempty"`
}

// toBinding 返回 nil 表示请求没有携带授权绑定（非 SSO 关闭场景）。
// resource 缺省与 /authorize 一致（UserinfoAudience），否则两侧默认值不同会导致
// 合法的登录事务在授权时被判为「绑定不一致」。
func (b *authzBinding) toBinding() *authtxn.Binding {
	if b == nil || b.ClientID == "" || b.RedirectURI == "" || b.CodeChallenge == "" {
		return nil
	}
	resource := b.Resource
	if resource == "" {
		resource = oidc.UserinfoAudience
	}
	return &authtxn.Binding{
		ClientID: b.ClientID, RedirectURI: b.RedirectURI, ResponseType: b.ResponseType,
		Scope: b.Scope, State: b.State, Nonce: b.Nonce,
		CodeChallenge: b.CodeChallenge, CodeChallengeMethod: b.CodeChallengeMethod,
		Resource: resource,
	}
}

// passwordLoginInput 是两个账密入口共用的请求体形状。字段增删只发生在这里，
// handler 只负责解码与写响应。
type passwordLoginInput struct {
	Identifier      string              `json:"identifier"`
	Password        string              `json:"password"`
	CaptchaID       string              `json:"captcha_id,omitempty"`
	CaptchaAns      string              `json:"captcha_answer,omitempty"`
	CaptchaX        int                 `json:"captcha_x,omitempty"`
	CaptchaY        int                 `json:"captcha_y,omitempty"`
	CaptchaPoints   []captchaPointInput `json:"captcha_points,omitempty"`
	CaptchaAngle    int                 `json:"captcha_angle,omitempty"`
	Authorization   *authzBinding       `json:"authorization,omitempty"`
	TermsVersionIDs []string            `json:"terms_version_ids,omitempty"`
}

// passwordLogin 是一个账密登录模块：它拥有认证、审计排序与凭据交付的先后关系。
// 两个 HTTP 入口只在租户来源和响应写法上不同，不各自重述这条规则。
type passwordLogin struct {
	auth     *usecase.AuthUsecase
	auditor  *notify.Auditor
	iss      *sessionissue.Issuer
	recovery RecoveryService
	issuer   string
	secure   bool
}

// Run 先确认账密，再落审计事实，最后交付凭据。任何一步失败都不交付。
// 所有 seam 由构造期注入，不存在「只认证不交付」的降级路径。
func (l passwordLogin) Run(ctx context.Context, tenantID string, req *http.Request, in passwordLoginInput) (*usecase.LoginResult, loginDelivery, error) {
	// 设备事实优先复用 DeviceMiddleware 注入的可信 IP/UA（遵守 TRUSTED_PROXIES）；
	// 仅在孤立单测未经过中间件时才回落到 req.RemoteAddr。
	if sso.DeviceFromContext(ctx).IP == "" {
		ctx = withRequestDevice(ctx, req)
	}
	result, err := l.auth.Login(ctx, usecase.LoginInput{
		Identifier: in.Identifier, Password: in.Password,
		CaptchaID:  in.CaptchaID,
		CaptchaAns: in.CaptchaAns, CaptchaX: in.CaptchaX, CaptchaY: in.CaptchaY,
		CaptchaPoints:   toCaptchaPoints(in.CaptchaPoints),
		CaptchaAngle:    in.CaptchaAngle,
		Authorization:   in.Authorization.toBinding(),
		TermsVersionIDs: in.TermsVersionIDs,
	})
	if err != nil {
		// 审计失败时不能返回「未知是否留下关键事实」的成功。
		if auditErr := recordLoginAudit(ctx, l.auditor, "", in.Identifier, "failure", req,
			map[string]any{"reason": apiErrorCode(err)}); auditErr != nil {
			return nil, loginDelivery{}, auditErr
		}
		return nil, loginDelivery{}, err
	}
	// 邮箱验证前置：密码正确但未验证时不得交付任何凭据。发信与审计完成后
	// 返回专用 401，前端据此导航到验证页；凭据交付在此短路。
	if result.NeedsEmailVerification {
		_ = l.recovery.RequestVerification(ctx, tenantID, result.User.ID, result.User.Email)
		if auditErr := recordLoginAudit(ctx, l.auditor, result.User.ID, in.Identifier, "failure", req,
			map[string]any{"reason": response.CodeEmailVerificationRequired}); auditErr != nil {
			return nil, loginDelivery{}, auditErr
		}
		return nil, loginDelivery{}, response.NewAPIError(
			response.CodeEmailVerificationRequired,
			"email verification required before sign-in",
			map[string]any{"identifier": result.User.Email},
		)
	}
	// actor 只取权威主体，经统一的 authcompletion 审计 seam 落盘（F1 §1 fail-closed）。
	// 未装配 completion 审计器的孤立单测回落到流程持有的 auditor。
	if l.auth.Completion() != nil && l.auditor != nil {
		l.auth.Completion().WithAuditor(l.auditor)
		if err := l.auth.Completion().AuditLogin(ctx, result.Context); err != nil {
			return nil, loginDelivery{}, err
		}
	} else if err := recordLoginAudit(ctx, l.auditor, result.User.ID, "", "success", req, nil); err != nil {
		return nil, loginDelivery{}, err
	}
	delivery, err := deliverLogin(ctx, l.iss, tenantID, result.Context, in.Authorization.toBinding(), l.issuer, l.secure)
	return result, delivery, err
}

// loginDelivery 是一次登录交付的结果：会话 Cookie，或只服务本次授权的一次性事务。
type loginDelivery struct {
	UserID       string
	Done         sessionissue.Completion
	AuthorizeURL string
}

// DeviceMiddleware 是所有端点共用的设备事实注入点。它在 surface 的路由链最
// 前面执行，让 handler、usecase 与 authcompletion 在一次请求内读到同一份
// IP/UA——尤其是 RecordLoginOnComplete 必须在 completion 内部就拿到设备，
// 而不是等到交付会话时才注入。
// IP 统一取 Gin 的 c.ClientIP()，遵守 surface 配置的 TRUSTED_PROXIES：
// 可信反代下解析真实来源 IP，非可信来源伪造的 X-Forwarded-For 自动忽略。
func DeviceMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		ctx := sso.WithDevice(c.Request.Context(), sso.Device{IP: c.ClientIP(), UserAgent: c.Request.UserAgent()})
		c.Request = c.Request.WithContext(ctx)
		c.Next()
	}
}

// withRequestDevice 把请求的 IP/UA 作为设备事实放进 ctx，供会话存储记录。
// IP 用与限流/审计相同的 clientIP，不信任任何请求体字段；无 req 时原样返回。
func withRequestDevice(ctx context.Context, req *http.Request) context.Context {
	if req == nil {
		return ctx
	}
	return sso.WithDevice(ctx, sso.Device{IP: clientIP(req), UserAgent: req.UserAgent()})
}

// deliverLogin 把已完成的认证交给 sessionissue 决定交付方式。
// 这是五个登录入口共用的唯一交付点：它们不再各自决定「建不建会话」。
func deliverLogin(ctx context.Context, iss *sessionissue.Issuer, tenantID string,
	subject authn.Context, bind *authtxn.Binding, issuer string, secure bool) (loginDelivery, error) {
	ticket, err := iss.Admit(ctx, tenantID)
	if err != nil {
		return loginDelivery{}, err
	}
	done, err := iss.Complete(ctx, ticket, subject, bind, secure)
	if err != nil {
		return loginDelivery{}, err
	}
	out := loginDelivery{UserID: subject.UserID, Done: done}
	if done.Transaction != "" && bind != nil {
		out.AuthorizeURL = done.AuthorizeURL(issuer, ticket.TenantID(), *bind)
	}
	return out, nil
}

// writeLoginDelivery 写响应：会话模式下发 Cookie，事务模式返回可继续授权的 URL。
// extra 携带调用方语义字段（如 verified/confirmed），不覆盖交付本身的事实。
func writeLoginDelivery(w http.ResponseWriter, d loginDelivery, extra map[string]any) {
	d.Done.Write(w)
	data := map[string]any{"user_id": d.UserID}
	if d.Done.Session != nil {
		data["expires_at"] = d.Done.Session.Session.ExpiresAt
	}
	if d.AuthorizeURL != "" {
		// 前端据此跳转；不返回事务 token 本身，避免它进入普通日志或本地存储。
		data["authorization_url"] = d.AuthorizeURL
		data["expires_in"] = int(authtxn.TTL.Seconds())
	}
	for k, v := range extra {
		data[k] = v
	}
	response.OK(w, data)
}

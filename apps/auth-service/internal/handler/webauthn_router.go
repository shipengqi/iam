package handler

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/selfservice"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	waweb "github.com/iam-platform/iam/apps/auth-service/internal/webauthn"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/terms"
)

// WebAuthnRouter 提供 Passkey 注册、认证与凭据管理端点。
type WebAuthnRouter struct {
	surface     *httpsurface.Surface
	manager     *waweb.Manager
	sessions    sso.Store
	subject     *SubjectResolver
	sessionIss  *sessionissue.Issuer // 会话签发唯一入口；Passkey 登录不再自建策略
	selfService *selfservice.Module
	// Passkey 只提交可信证据；完成流程由共同 module 拥有。
	completion *authcompletion.Module
	challenges mfachallenge.Store
	terms      *terms.Service
	issuer     string
	limiter    *ratelimit.Limiter
}

// WebAuthnRouterDeps is the complete interface of the Passkey module. The
// authentication judge and challenge store are required: without them a
// Passkey assertion would bypass the current assurance policy. The limiter is
// required for the same reason: 断言入口必须与密码登录同一条限流策略，
// 装配期缺它就等于对外提供一个不限速的凭据校验接口。
type WebAuthnRouterDeps struct {
	Surface     *httpsurface.Surface
	Manager     *waweb.Manager
	Sessions    sso.Store
	SessionIss  *sessionissue.Issuer
	SelfService *selfservice.Module
	Keys        tokenVerifier
	Completion  *authcompletion.Module
	Challenges  mfachallenge.Store
	Terms       *terms.Service
	Issuer      string
	Limiter     *ratelimit.Limiter
}

// NewWebAuthnRouter constructs the whole Passkey module in one call.
func NewWebAuthnRouter(deps WebAuthnRouterDeps) *WebAuthnRouter {
	if deps.Surface == nil || deps.Manager == nil || deps.Sessions == nil ||
		deps.SessionIss == nil || deps.SelfService == nil || deps.Keys == nil ||
		deps.Completion == nil || deps.Limiter == nil {
		panic("handler: incomplete WebAuthn router dependencies")
	}
	gin.SetMode(gin.ReleaseMode)
	r := &WebAuthnRouter{
		surface: deps.Surface, manager: deps.Manager, sessions: deps.Sessions,
		sessionIss: deps.SessionIss, selfService: deps.SelfService,
		subject:    NewSubjectResolver(deps.Sessions, deps.Keys),
		completion: deps.Completion, challenges: deps.Challenges, terms: deps.Terms,
		issuer: deps.Issuer, limiter: deps.Limiter,
	}
	r.routesOn(deps.Surface)
	return r
}

// limit 返回指定 scope 的限流中间件；限流器在构造期捕获，请求期只读。
func (r *WebAuthnRouter) limit(scope string) gin.HandlerFunc {
	return r.limiter.Middleware(scope)
}

func (r *WebAuthnRouter) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.surface.ServeHTTP(w, req)
}

func (r *WebAuthnRouter) Mount(s *httpsurface.Surface) {
	if s == nil || s == r.surface {
		return
	}
	r.surface = s
	r.routesOn(s)
}

func (r *WebAuthnRouter) routes() { r.routesOn(r.surface) }

func (r *WebAuthnRouter) routesOn(s *httpsurface.Surface) {
	s.Routes(
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/webauthn/register/begin",
			Tenant: httpsurface.TenantHeader, Handler: r.registerBegin},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/webauthn/register/finish",
			Tenant: httpsurface.TenantHeader, Handler: r.registerFinish},
		// Passkey 登录的两个阶段都限流：begin 会触达用户存储，finish 会做签名校验，
		// 两者都是可被批量调用的凭据校验面。
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/webauthn/login/begin",
			Tenant:      httpsurface.TenantHeader,
			Middlewares: []gin.HandlerFunc{r.limit("login")}, Handler: r.loginBegin},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/webauthn/login/finish",
			Tenant:      httpsurface.TenantHeader,
			Middlewares: []gin.HandlerFunc{r.limit("login")}, Handler: r.loginFinish},
		httpsurface.Route{Method: http.MethodGet, Path: "/api/v1/webauthn/credentials",
			Tenant: httpsurface.TenantHeader, Handler: r.listCredentials},
		httpsurface.Route{Method: http.MethodDelete, Path: "/api/v1/webauthn/credentials/:id",
			Tenant: httpsurface.TenantHeader, Handler: r.deleteCredential},
	)
}

// currentSubject 要求已登录 SSO Session：注册与管理凭据都必须在已认证态下操作。
// 解析委托给认证域统一的 SubjectResolver，信任级别为 SessionOnly。
//
// 返回整个 Subject 而不只是两个 ID：凭据集变更后要重签「这一个」会话，
// 重签需要原会话的认证事实与口令，只拿 ID 是拼不回来的。
func (r *WebAuthnRouter) currentSubject(req *http.Request) (*Subject, *response.APIError) {
	return r.subject.Resolve(req, SubjectSessionOnly)
}

// renewSession 把凭据变更后的会话重新交付给调用方。
//
// 注册/删除 Passkey 会递增账号凭据代际，而会话记录的是签发时的代际：
// 不重签的话，调用方下一次请求就会被代际校验判成失效——等于用一次
// 安全设置操作把自己踢下线（AUTH-25）。这里沿用原会话的认证事实，
// 只把代际换成变更后的权威值，并轮换会话口令。
func (r *WebAuthnRouter) renewSession(req *http.Request, subject *Subject, credentialVersion int64) (sessionissue.Completion, error) {
	ctx := req.Context()
	if sso.DeviceFromContext(ctx).IP == "" {
		ctx = withRequestDevice(ctx, req)
	}
	ticket, err := r.sessionIss.Admit(ctx, subject.TenantID)
	if err != nil {
		return sessionissue.Completion{}, err
	}
	next := subject.Session.AuthContext()
	next.CredentialVersion = credentialVersion
	return r.sessionIss.Renew(ctx, ticket, subject.Session, next, r.surface.CookieSecure(req))
}

// writeRenewal 下发轮换后的 Cookie 与响应体。message 保留调用方原有语义字段。
func writeRenewal(w http.ResponseWriter, done sessionissue.Completion, message string) {
	done.Write(w)
	data := map[string]any{"message": message}
	if done.Session != nil {
		data["expires_at"] = done.Session.Session.ExpiresAt
	}
	response.OK(w, data)
}

func waError(err error) *response.APIError {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, waweb.ErrSessionInvalid):
		return response.NewAPIError(response.CodeValidation, "WebAuthn ceremony session invalid or expired", nil)
	case errors.Is(err, waweb.ErrUserDisabled):
		return response.NewAPIError(response.CodeForbidden, "user is not active", nil)
	case errors.Is(err, waweb.ErrCredentialExists):
		return response.NewAPIError(response.CodeConflict, "credential already registered", nil)
	case errors.Is(err, waweb.ErrCredentialUnknown), errors.Is(err, waweb.ErrNotFound):
		return response.NewAPIError(response.CodeNotFound, "credential or user not found", nil)
	case errors.Is(err, waweb.ErrCloneWarning):
		// 断言签名合法，但同一私钥可能已被复制。这把 Passkey 必须由本人
		// 用其它方式登录后删除，不能靠再试一次绕过。
		return response.NewAPIError(response.CodeForbidden,
			"this passkey reported a possible cloned authenticator and cannot be used; remove it from security settings", nil)
	}
	// 存储/DB 等基础设施故障已是精确 *APIError 的，原样透传（保留 503/403 语义）。
	var apiErr *response.APIError
	if errors.As(err, &apiErr) {
		return apiErr
	}
	// 客户端 WebAuthn 协议/签名/解析错误归类为 400，而非 503 服务不可用。
	var protoErr *protocol.Error
	if errors.As(err, &protoErr) {
		return response.NewAPIError(response.CodeValidation, "WebAuthn assertion or attestation failed", nil)
	}
	// 未知错误 fail-closed 503：它不是「协议验证失败」（400），文案固定不回传底层细节。
	return response.NewAPIError(response.CodeStateUnavailable,
		"WebAuthn verification temporarily unavailable", nil)
}

// loginBeginError 把「认证起点」的失败折叠成同一个响应。
//
// BeginLogin 会先按标识查用户、再检查账号状态与凭据数量：未知用户（404）、
// 已禁用账号（403）、无可用凭据（404）若各返回不同状态与文案，这个公开端点
// 就是一个账号枚举接口。三者统一成同一个 404。基础设施故障仍按 waError 上抛
// 503 —— 存储读不出来不能被折叠成「没有这个人」。
func loginBeginError(err error) *response.APIError {
	switch {
	case errors.Is(err, waweb.ErrNotFound), errors.Is(err, waweb.ErrUserDisabled),
		errors.Is(err, waweb.ErrCredentialUnknown):
		return response.NewAPIError(response.CodeNotFound, "credential or user not found", nil)
	}
	return waError(err)
}

func (r *WebAuthnRouter) inspectChallenge(req *http.Request, token, purpose string) (mfachallenge.Challenge, error) {
	if r.challenges == nil {
		return mfachallenge.Challenge{}, response.NewAPIError(response.CodeStateUnavailable, "MFA challenge store is not configured", nil)
	}
	ch, err := r.challenges.Inspect(req.Context(), token)
	if err != nil {
		if errors.Is(err, mfachallenge.ErrInvalidChallenge) {
			return mfachallenge.Challenge{}, response.NewAPIError(response.CodeUnauthorized, "invalid or expired MFA challenge", nil)
		}
		return mfachallenge.Challenge{}, err
	}
	if ch.Purpose != purpose {
		return mfachallenge.Challenge{}, response.NewAPIError(response.CodeUnauthorized, "MFA challenge purpose mismatch", nil)
	}
	if reqTenant := r.surface.TenantID(req); reqTenant != "" && ch.TenantID != reqTenant {
		return mfachallenge.Challenge{}, response.NewAPIError(response.CodeForbidden, "MFA challenge belongs to another tenant", nil)
	}
	return ch, nil
}

func (r *WebAuthnRouter) consumeChallenge(req *http.Request, token, purpose string) (mfachallenge.Challenge, error) {
	if r.challenges == nil {
		return mfachallenge.Challenge{}, response.NewAPIError(response.CodeStateUnavailable, "MFA challenge store is not configured", nil)
	}
	ch, err := r.challenges.Consume(req.Context(), token)
	if err != nil {
		if errors.Is(err, mfachallenge.ErrInvalidChallenge) {
			return mfachallenge.Challenge{}, response.NewAPIError(response.CodeUnauthorized, "invalid or expired MFA challenge", nil)
		}
		return mfachallenge.Challenge{}, err
	}
	if ch.Purpose != purpose {
		return mfachallenge.Challenge{}, response.NewAPIError(response.CodeUnauthorized, "MFA challenge purpose mismatch", nil)
	}
	if reqTenant := r.surface.TenantID(req); reqTenant != "" && ch.TenantID != reqTenant {
		return mfachallenge.Challenge{}, response.NewAPIError(response.CodeForbidden, "MFA challenge belongs to another tenant", nil)
	}
	return ch, nil
}

func (r *WebAuthnRouter) registerBegin(c *gin.Context) {
	req := c.Request
	// 支持两种入口：1) 受限 MFA 首次绑定/恢复（请求体带 mfa_token）；2) 已登录 SSO 会话自助绑定。
	var in struct {
		MFAToken string `json:"mfa_token,omitempty"`
	}
	if req.ContentLength != 0 && req.Body != nil {
		_ = r.surface.DecodeJSON(req, &in)
	}
	var tenantID, userID string
	if token := strings.TrimSpace(in.MFAToken); token != "" {
		ch, err := r.inspectChallenge(req, token, mfachallenge.PurposeEnroll)
		if err != nil {
			response.Fail(c.Writer, err)
			return
		}
		ctx := domain.WithTenant(req.Context(), ch.TenantID)
		if err := r.completion.AuthorizeOriginal(ctx, ch.AuthContext()); err != nil {
			response.Fail(c.Writer, err)
			return
		}
		tenantID, userID = ch.TenantID, ch.UserID
	} else {
		subject, apiErr := r.currentSubject(req)
		if apiErr != nil {
			response.Fail(c.Writer, apiErr)
			return
		}
		tenantID, userID = subject.TenantID, subject.UserID
	}
	ctx := domain.WithTenant(req.Context(), tenantID)
	if err := r.completion.CheckFactorAllowed(ctx, tenantID, userID, domain.OrgMFAFactorWebAuthn); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	options, sessionID, err := r.manager.BeginRegistration(ctx, tenantID, userID)
	if err != nil {
		response.Fail(c.Writer, waError(err))
		return
	}
	response.OK(c.Writer, map[string]any{"session_id": sessionID, "options": options})
}

func (r *WebAuthnRouter) registerFinish(c *gin.Context) {
	req := c.Request
	var in struct {
		MFAToken   string          `json:"mfa_token,omitempty"`
		SessionID  string          `json:"session_id"`
		Credential json.RawMessage `json:"credential"`
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if in.SessionID == "" || len(in.Credential) == 0 {
		response.Fail(c.Writer, response.NewAPIError(response.CodeValidation, "session_id and credential are required", nil))
		return
	}
	// 受限 MFA 首次绑定/恢复路径：消费 PurposeEnroll 事务，确认 WebAuthn 后交付完整登录凭据。
	if token := strings.TrimSpace(in.MFAToken); token != "" {
		ch, err := r.consumeChallenge(req, token, mfachallenge.PurposeEnroll)
		if err != nil {
			response.Fail(c.Writer, err)
			return
		}
		ctx := domain.WithTenant(req.Context(), ch.TenantID)
		if err := r.completion.AuthorizeOriginal(ctx, ch.AuthContext()); err != nil {
			response.Fail(c.Writer, err)
			return
		}
		if err := r.completion.CheckFactorAllowed(ctx, ch.TenantID, ch.UserID, domain.OrgMFAFactorWebAuthn); err != nil {
			response.Fail(c.Writer, err)
			return
		}
		if _, err := r.manager.FinishRegistration(ctx, ch.TenantID, ch.UserID, in.SessionID, in.Credential); err != nil {
			response.Fail(c.Writer, waError(err))
			return
		}
		// 绑定确认完成：去除受限恢复标记并追加 WebAuthn 因子证据，交由 AfterConfirmation 完成代际对齐与判定。
		confirmed := ch.AuthContext().Without(authn.MethodRecoveryCode).Verified(authn.MethodWebAuthn, time.Now().UTC(), false)
		completed, err := r.completion.AfterConfirmation(ctx, confirmed, ch.Binding)
		if err != nil {
			response.Fail(c.Writer, err)
			return
		}
		deliveryCtx := ctx
		if sso.DeviceFromContext(deliveryCtx).IP == "" {
			deliveryCtx = withRequestDevice(deliveryCtx, req)
		}
		if err := r.completion.AuditLogin(deliveryCtx, completed.Context); err != nil {
			response.Fail(c.Writer, err)
			return
		}
		delivery, err := deliverLogin(deliveryCtx, r.sessionIss, ch.TenantID, completed.Context, ch.Binding, r.issuer, r.surface.CookieSecure(req))
		if err != nil {
			response.Fail(c.Writer, err)
			return
		}
		writeLoginDelivery(c.Writer, delivery, nil)
		return
	}

	subject, apiErr := r.currentSubject(req)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	ctx := domain.WithTenant(req.Context(), subject.TenantID)
	if err := r.completion.CheckFactorAllowed(ctx, subject.TenantID, subject.UserID, domain.OrgMFAFactorWebAuthn); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	version, err := r.manager.FinishRegistration(ctx, subject.TenantID, subject.UserID, in.SessionID, in.Credential)
	if err != nil {
		response.Fail(c.Writer, waError(err))
		return
	}
	// 凭据已落库、代际已递增：必须把调用方会话换到新代际，否则它下一次
	// 请求就会被判为旧代际。
	done, err := r.renewSession(req, subject, version)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	writeRenewal(c.Writer, done, "credential registered")
}

func (r *WebAuthnRouter) loginBegin(c *gin.Context) {
	req := c.Request
	tenantID := r.surface.TenantID(req)
	// 与 loginFinish 同一准入起点：跨区/不可用租户在触碰 ceremony manager 之前被拒绝。
	ticket, err := r.sessionIss.Admit(req.Context(), tenantID)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	tenantID = ticket.TenantID()
	var in struct {
		Identifier string `json:"identifier"`
		MFAToken   string `json:"mfa_token,omitempty"`
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if token := strings.TrimSpace(in.MFAToken); token != "" {
		ch, err := r.inspectChallenge(req, token, mfachallenge.PurposeLogin)
		if err != nil {
			response.Fail(c.Writer, err)
			return
		}
		ctx := domain.WithTenant(req.Context(), ch.TenantID)
		if err := r.completion.AuthorizeOriginal(ctx, ch.AuthContext()); err != nil {
			response.Fail(c.Writer, err)
			return
		}
		options, sessionID, err := r.manager.BeginLoginForUser(ctx, ch.TenantID, ch.UserID)
		if err != nil {
			response.Fail(c.Writer, loginBeginError(err))
			return
		}
		response.OK(c.Writer, map[string]any{"session_id": sessionID, "options": options})
		return
	}
	if strings.TrimSpace(in.Identifier) == "" {
		response.Fail(c.Writer, response.NewAPIError(response.CodeValidation, "identifier is required", nil))
		return
	}
	options, sessionID, err := r.manager.BeginLogin(req.Context(), tenantID, in.Identifier)
	if err != nil {
		response.Fail(c.Writer, loginBeginError(err))
		return
	}
	response.OK(c.Writer, map[string]any{"session_id": sessionID, "options": options})
}

func (r *WebAuthnRouter) loginFinish(c *gin.Context) {
	req := c.Request
	// 纯本地校验先做：畸形请求以 400 拒绝，不触发租户准入读取。
	var in struct {
		MFAToken        string          `json:"mfa_token,omitempty"`
		SessionID       string          `json:"session_id"`
		Credential      json.RawMessage `json:"credential"`
		Authorization   *authzBinding   `json:"authorization,omitempty"`
		TermsVersionIDs []string        `json:"terms_version_ids,omitempty"`
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if in.SessionID == "" || len(in.Credential) == 0 {
		response.Fail(c.Writer, response.NewAPIError(response.CodeValidation, "session_id and credential are required", nil))
		return
	}
	ticket, err := r.sessionIss.Admit(req.Context(), r.surface.TenantID(req))
	if err != nil {
		response.Fail(c.Writer, err) // 400/403/503 原样上抛，与其它登录入口同一语义
		return
	}
	tenantID := ticket.TenantID()
	ctx := domain.WithTenant(req.Context(), tenantID)

	var pending *mfachallenge.Challenge
	if token := strings.TrimSpace(in.MFAToken); token != "" {
		ch, err := r.consumeChallenge(req, token, mfachallenge.PurposeLogin)
		if err != nil {
			response.Fail(c.Writer, err)
			return
		}
		if err := r.completion.AuthorizeOriginal(ctx, ch.AuthContext()); err != nil {
			response.Fail(c.Writer, err)
			return
		}
		pending = &ch
	}

	u, userVerified, err := r.manager.FinishLoginWithEvidence(ctx, tenantID, in.SessionID, in.Credential)
	if err != nil {
		response.Fail(c.Writer, waError(err))
		return
	}
	if pending != nil && (u.ID != pending.UserID || u.TenantID != pending.TenantID) {
		response.Fail(c.Writer, response.NewAPIError(response.CodeUnauthorized, "WebAuthn credential does not match MFA challenge subject", nil))
		return
	}
	if r.terms != nil && len(in.TermsVersionIDs) > 0 {
		dev := sso.DeviceFromContext(ctx)
		if dev.IP == "" {
			dev = sso.Device{IP: c.ClientIP(), UserAgent: req.UserAgent()}
		}
		if err := r.terms.Accept(ctx, tenantID, u.ID, in.TermsVersionIDs, dev.IP, dev.UserAgent); err != nil {
			response.Fail(c.Writer, err)
			return
		}
	}
	// 断言成功只证明「持有凭据」；是否达到当前要求仍由统一判定决定。
	// 若携带 mfa_token（密码+安全密钥组合），在原密码上下文上追加 WebAuthn 证据；
	// 否则构建独立 Passkey 上下文（强制 MFA 下需本次 UV 才成立，C40）。
	binding := in.Authorization.toBinding()
	var subject authn.Context
	if pending != nil {
		subject = pending.AuthContext().Verified(authn.MethodWebAuthn, time.Now().UTC(), userVerified)
		if binding == nil {
			binding = pending.Binding
		}
	} else {
		subject = authn.NewContext(tenantID, u.ID, u.CredentialVersion, time.Now().UTC(), authn.MethodWebAuthn)
		subject.UserVerified = userVerified
	}
	completed, err := r.completion.Finish(ctx, subject, binding)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	subject = completed.Context
	deliveryCtx := ctx
	if sso.DeviceFromContext(deliveryCtx).IP == "" {
		deliveryCtx = withRequestDevice(deliveryCtx, req)
	}
	if err := r.completion.AuditLogin(deliveryCtx, subject); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	delivery, err := deliverLogin(deliveryCtx, r.sessionIss, tenantID, subject, binding, r.issuer, r.surface.CookieSecure(req))
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	writeLoginDelivery(c.Writer, delivery, nil)
}

func (r *WebAuthnRouter) listCredentials(c *gin.Context) {
	subject, apiErr := r.currentSubject(c.Request)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	creds, err := r.manager.ListCredentials(c.Request.Context(), subject.TenantID, subject.UserID)
	if err != nil {
		response.Fail(c.Writer, waError(err))
		return
	}
	response.OK(c.Writer, map[string]any{"credentials": creds})
}

func (r *WebAuthnRouter) deleteCredential(c *gin.Context) {
	req := c.Request
	subject, apiErr := r.currentSubject(req)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	id, err := base64.RawURLEncoding.DecodeString(c.Param("id"))
	if err != nil || len(id) == 0 {
		response.Fail(c.Writer, response.NewAPIError(response.CodeValidation, "invalid credential id", nil))
		return
	}
	ctx := req.Context()
	if sso.DeviceFromContext(ctx).IP == "" {
		ctx = withRequestDevice(ctx, req)
	}
	done, err := r.selfService.DeletePasskey(ctx, subject.Session, id, r.surface.CookieSecure(req))
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	writeRenewal(c.Writer, done, "credential deleted")
}

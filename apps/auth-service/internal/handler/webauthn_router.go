package handler

import (
	"context"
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
		// 自助注册与断言登录一样是凭据变更面：begin 会读取用户/凭据并写仪式状态，
		// finish 会做 attestation 校验并落库；两阶段共用独立 IP 窗口，同时模块内
		// 对已登录会话施加用户级步进预算、近期认证与原子审计。
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/webauthn/register/begin",
			Tenant:      httpsurface.TenantHeader,
			Middlewares: []gin.HandlerFunc{r.limit(ratelimit.ScopeWebAuthnRegister)}, Handler: r.registerBegin},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/webauthn/register/finish",
			Tenant:      httpsurface.TenantHeader,
			Middlewares: []gin.HandlerFunc{r.limit(ratelimit.ScopeWebAuthnRegister)}, Handler: r.registerFinish},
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

// checkChallengeBinding 核对事务的目的与租户归属。归属不符说明请求不属于
// 该事务：不消费、不重签，合法持有人的事务保持可用。
func checkChallengeBinding(ch mfachallenge.Challenge, purpose, tenantID string) (mfachallenge.Challenge, error) {
	if ch.Purpose != purpose {
		return mfachallenge.Challenge{}, response.NewAPIError(response.CodeUnauthorized, "MFA challenge purpose mismatch", nil)
	}
	if tenantID != "" && ch.TenantID != tenantID {
		return mfachallenge.Challenge{}, response.NewAPIError(response.CodeForbidden, "MFA challenge belongs to another tenant", nil)
	}
	return ch, nil
}

// peekChallenge 校验事务存在、目的与租户归属，但不消费。
func (r *WebAuthnRouter) peekChallenge(ctx context.Context, token, purpose, tenantID string) (mfachallenge.Challenge, error) {
	if r.challenges == nil {
		return mfachallenge.Challenge{}, response.NewAPIError(response.CodeStateUnavailable, "MFA challenge store is not configured", nil)
	}
	ch, err := r.challenges.Inspect(ctx, token)
	if err != nil {
		if errors.Is(err, mfachallenge.ErrInvalidChallenge) {
			return mfachallenge.Challenge{}, response.NewAPIError(response.CodeUnauthorized, "invalid or expired MFA challenge", nil)
		}
		return mfachallenge.Challenge{}, err
	}
	return checkChallengeBinding(ch, purpose, tenantID)
}

// consumeValidatedChallenge 先预检再原子消费：目的或租户归属不符的请求在
// 消费前被拒绝，不能销毁合法持有人仍需使用的待完成事务；消费后再核对一次
// 归属，防止预检与消费之间事务被替换。
func (r *WebAuthnRouter) consumeValidatedChallenge(ctx context.Context, token, purpose, tenantID string) (mfachallenge.Challenge, error) {
	if _, err := r.peekChallenge(ctx, token, purpose, tenantID); err != nil {
		return mfachallenge.Challenge{}, err
	}
	ch, err := r.challenges.Consume(ctx, token)
	if err != nil {
		if errors.Is(err, mfachallenge.ErrInvalidChallenge) {
			return mfachallenge.Challenge{}, response.NewAPIError(response.CodeUnauthorized, "invalid or expired MFA challenge", nil)
		}
		return mfachallenge.Challenge{}, err
	}
	return checkChallengeBinding(ch, purpose, tenantID)
}

func (r *WebAuthnRouter) inspectChallenge(req *http.Request, token, purpose string) (mfachallenge.Challenge, error) {
	return r.peekChallenge(req.Context(), token, purpose, r.surface.TenantID(req))
}

// challengeFailure 区分一次已消费事务上的失败能否重签续试。
type challengeFailure int

const (
	// challengeTerminal：原认证失效、策略拒绝或账号不可用，重试同一事务没有意义。
	challengeTerminal challengeFailure = iota
	// challengeRetryable：断言/attestation 校验失败或临时故障；重签新 token 并消耗一次尝试。
	challengeRetryable
)

// waFailureClass 按 WebAuthn 校验错误判定重试价值：协议/凭据/仪式失败与
// 基础设施故障可重试；账号停用、用户不存在与克隆告警属于终止状态，
// 重试不会成功，不发放新 token。
func waFailureClass(err error) challengeFailure {
	switch {
	case errors.Is(err, waweb.ErrUserDisabled), errors.Is(err, waweb.ErrNotFound), errors.Is(err, waweb.ErrCloneWarning):
		return challengeTerminal
	default:
		return challengeRetryable
	}
}

// retryChallenge 为已消费的事务重签一个新 token 并附回错误 details，
// 客户端替换 mfa_token 后重新调用对应 begin 端点即可重试 finish，
// 无需重新输入密码或重新走恢复流程。验证失败与临时故障同样消耗一次尝试，
// 上限沿用事务载荷中的策略快照；达到上限返回 INVALID_MFA_CHALLENGE 且不再
// 发放 token（必须重新认证）。旧 token 已被消费，不能重放。
// 重签本身失败时返回原始错误，不掩盖根因。
func (r *WebAuthnRouter) retryChallenge(ctx context.Context, ch mfachallenge.Challenge, cause error, class challengeFailure) error {
	if class == challengeTerminal || r.challenges == nil {
		return cause
	}
	if ch.Attempts+1 >= ch.AttemptsLimit() {
		return invalidMFAChallenge()
	}
	retry := ch
	retry.Attempts = ch.Attempts + 1
	retry.Verified = false
	issued, err := r.challenges.Reissue(ctx, retry)
	if err != nil {
		return cause
	}
	var apiErr *response.APIError
	if errors.As(cause, &apiErr) {
		// 复制后再写 details：原错误可能来自共享实例，不能就地改写。
		withRetry := *apiErr
		withRetry.Details = map[string]any{
			"mfa_token":     issued.Token,
			"attempts_left": issued.AttemptsLeft,
		}
		return &withRetry
	}
	return cause
}

// markWebAuthnVerified 把判定完成的认证事实写回事务：审计或签发失败时，
// 同一 token 的重试只做交付，不要求重新完成 WebAuthn 断言或绑定。
// 交付成功后由 Clear 作废，验证事实不能重放。
func (r *WebAuthnRouter) markWebAuthnVerified(ctx context.Context, token string, ch mfachallenge.Challenge, subject authn.Context) error {
	verified := ch
	verified.Methods = subject.Methods
	verified.AuthTime = subject.AuthTime
	verified.UserVerified = subject.UserVerified
	verified.CredentialVersion = subject.CredentialVersion
	return r.challenges.MarkVerified(ctx, token, verified)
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
	var session *sso.Session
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
		tenantID, userID, session = subject.TenantID, subject.UserID, subject.Session
	}
	ctx := domain.WithTenant(req.Context(), tenantID)
	if err := r.completion.CheckFactorAllowed(ctx, tenantID, userID, domain.OrgMFAFactorWebAuthn); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	var (
		options  any
		ceremony string
		err      error
	)
	if session != nil {
		// 普通已登录会话路径：由 selfservice 统一执行用户预算、近期认证与主体绑定，
		// 受限首登/恢复（mfa_token）不受此规则影响。
		options, ceremony, err = r.selfService.BeginPasskeyRegistration(ctx, session)
		if err != nil {
			response.Fail(c.Writer, err)
			return
		}
	} else {
		options, ceremony, err = r.manager.BeginRegistration(ctx, tenantID, userID)
		if err != nil {
			response.Fail(c.Writer, waError(err))
			return
		}
	}
	response.OK(c.Writer, map[string]any{"session_id": ceremony, "options": options})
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
		ch, err := r.consumeValidatedChallenge(req.Context(), token, mfachallenge.PurposeEnroll, r.surface.TenantID(req))
		if err != nil {
			response.Fail(c.Writer, err)
			return
		}
		ctx := domain.WithTenant(req.Context(), ch.TenantID)
		// 同次事务恢复：凭据已在上一轮确认绑定，重试只补判定与交付，
		// 不重新要求 attestation（ceremony 已一次性消费）。
		if ch.Verified {
			r.finishRestrictedWebAuthnEnroll(c, req, ctx, ch, token, ch.AuthContext())
			return
		}
		if err := r.completion.AuthorizeOriginal(ctx, ch.AuthContext()); err != nil {
			response.Fail(c.Writer, err)
			return
		}
		if err := r.completion.CheckFactorAllowed(ctx, ch.TenantID, ch.UserID, domain.OrgMFAFactorWebAuthn); err != nil {
			response.Fail(c.Writer, err)
			return
		}
		version, err := r.manager.FinishRegistration(ctx, ch.TenantID, ch.UserID, in.SessionID, in.Credential)
		if err != nil {
			// 断言/attestation 校验失败或临时故障：重签事务供客户端续试，
			// 避免已通过密码（或恢复码）的认证因一次校验失败被迫重来。
			response.Fail(c.Writer, r.retryChallenge(ctx, ch, waError(err), waFailureClass(err)))
			return
		}
		// 绑定确认完成：去除受限恢复标记并追加 WebAuthn 因子证据，交由 AfterConfirmation 完成代际对齐与判定。
		confirmed := ch.AuthContext().Without(authn.MethodRecoveryCode).Verified(authn.MethodWebAuthn, time.Now().UTC(), false)
		if version > 0 {
			confirmed.CredentialVersion = version
		}
		r.finishRestrictedWebAuthnEnroll(c, req, ctx, ch, token, confirmed)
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
	// 普通已登录会话路径：凭据写入、代际递增与注册审计在同一事务提交，
	// 随后轮换当前会话到新代际；受限首登/恢复（mfa_token）仍走上方独立分支。
	done, err := r.selfService.FinishPasskeyRegistration(
		ctx, subject.Session, in.SessionID, in.Credential, r.surface.CookieSecure(req))
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	writeRenewal(c.Writer, done, "credential registered")
}

// finishRestrictedWebAuthnEnroll 在凭据已确认绑定后完成判定、固化验证事实、
// 审计并交付完整登录凭据。同次事务恢复（ch.Verified）也走这里，只补交付。
func (r *WebAuthnRouter) finishRestrictedWebAuthnEnroll(c *gin.Context, req *http.Request, ctx context.Context,
	ch mfachallenge.Challenge, token string, confirmed authn.Context) {
	completed, err := r.completion.AfterConfirmation(ctx, confirmed, ch.Binding)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	deliveryCtx := ctx
	if sso.DeviceFromContext(deliveryCtx).IP == "" {
		deliveryCtx = withRequestDevice(deliveryCtx, req)
	}
	if err := r.markWebAuthnVerified(deliveryCtx, token, ch, completed.Context); err != nil {
		response.Fail(c.Writer, err)
		return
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
	// 凭据已交付：作废事务，使验证事实不能继续重放。
	_ = r.challenges.Clear(deliveryCtx, token)
	writeLoginDelivery(c.Writer, delivery, nil)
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
	token := strings.TrimSpace(in.MFAToken)
	if token != "" {
		ch, err := r.consumeValidatedChallenge(req.Context(), token, mfachallenge.PurposeLogin, tenantID)
		if err != nil {
			response.Fail(c.Writer, err)
			return
		}
		pending = &ch
	}

	// 断言成功只证明「持有凭据」；是否达到当前要求仍由统一判定决定。
	// 若携带 mfa_token（密码+安全密钥组合），在原密码上下文上追加 WebAuthn 证据；
	// 否则构建独立 Passkey 上下文（强制 MFA 下需本次 UV 才成立，C40）。
	binding := in.Authorization.toBinding()
	var subject authn.Context
	switch {
	case pending != nil && pending.Verified:
		// 同次事务恢复：断言已在上一轮验证成功（判定后审计/签发失败），
		// 重试只补条款记录与交付，不重新消费 WebAuthn 断言。
		if err := r.acceptLoginTerms(c, req, ctx, tenantID, pending.UserID, in.TermsVersionIDs); err != nil {
			response.Fail(c.Writer, err)
			return
		}
		subject = pending.AuthContext()
		if binding == nil {
			binding = pending.Binding
		}
	case pending != nil:
		if err := r.completion.AuthorizeOriginal(ctx, pending.AuthContext()); err != nil {
			response.Fail(c.Writer, err)
			return
		}
		u, userVerified, err := r.manager.FinishLoginWithEvidence(ctx, tenantID, in.SessionID, in.Credential)
		if err != nil {
			// 断言校验失败或临时故障：重签事务供客户端重新 begin + finish 续试，
			// 不销毁已通过密码的认证事务；尝试上限与防重放保持不变。
			response.Fail(c.Writer, r.retryChallenge(ctx, *pending, waError(err), waFailureClass(err)))
			return
		}
		if u.ID != pending.UserID || u.TenantID != pending.TenantID {
			fail := response.NewAPIError(response.CodeUnauthorized, "WebAuthn credential does not match MFA challenge subject", nil)
			response.Fail(c.Writer, r.retryChallenge(ctx, *pending, fail, challengeRetryable))
			return
		}
		if err := r.acceptLoginTerms(c, req, ctx, tenantID, u.ID, in.TermsVersionIDs); err != nil {
			response.Fail(c.Writer, r.retryChallenge(ctx, *pending, err, challengeRetryable))
			return
		}
		subject = pending.AuthContext().Verified(authn.MethodWebAuthn, time.Now().UTC(), userVerified)
		if binding == nil {
			binding = pending.Binding
		}
	default:
		u, userVerified, err := r.manager.FinishLoginWithEvidence(ctx, tenantID, in.SessionID, in.Credential)
		if err != nil {
			response.Fail(c.Writer, waError(err))
			return
		}
		if err := r.acceptLoginTerms(c, req, ctx, tenantID, u.ID, in.TermsVersionIDs); err != nil {
			response.Fail(c.Writer, err)
			return
		}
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
	if pending != nil {
		// 判定完成先固化验证事实：审计或签发失败时同一 token 重试只做交付。
		if err := r.markWebAuthnVerified(deliveryCtx, token, *pending, subject); err != nil {
			response.Fail(c.Writer, err)
			return
		}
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
	if pending != nil {
		// 凭据已交付：作废事务，使验证事实不能继续重放。
		_ = r.challenges.Clear(deliveryCtx, token)
	}
	writeLoginDelivery(c.Writer, delivery, nil)
}

// acceptLoginTerms 幂等记录本次登录提交的条款同意；失败时由调用方决定是否重签事务。
func (r *WebAuthnRouter) acceptLoginTerms(c *gin.Context, req *http.Request, ctx context.Context,
	tenantID, userID string, versionIDs []string) error {
	if r.terms == nil || len(versionIDs) == 0 {
		return nil
	}
	dev := sso.DeviceFromContext(ctx)
	if dev.IP == "" {
		dev = sso.Device{IP: c.ClientIP(), UserAgent: req.UserAgent()}
	}
	return r.terms.Accept(ctx, tenantID, userID, versionIDs, dev.IP, dev.UserAgent)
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

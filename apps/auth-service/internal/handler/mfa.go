package handler

import (
	"context"
	"errors"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// MFAVerifier 封装真实 MFA 校验：按租户与用户校验 TOTP/恢复码，并管理绑定。
// 用接口而非直接依赖 *mfa.Manager，便于测试与渐进接入。
type MFAVerifier interface {
	Verify(ctx context.Context, tenantID, userID, code string) error
	// VerifyFactor 返回本次真实使用的认证方法（otp / recovery）。
	// 恢复码只允许进入受限恢复，因此调用方必须能区分两者。
	VerifyFactor(ctx context.Context, tenantID, userID, code string) (string, error)
	Enroll(ctx context.Context, tenantID, userID, accountName string) (*mfa.Enrollment, error)
}

// MFASubjectResolver 由统一的 SubjectResolver 满足：MFA step-up 只接受 SSO 会话信任级别。
type MFASubjectResolver interface {
	Resolve(req *http.Request, policy SubjectPolicy) (*Subject, *response.APIError)
}

// NewMFASubject 构造 MFA 主体解析器，委托给认证域统一的 SubjectResolver。
// 保留此构造函数以兼容现有装配与测试；信任规则集中在其 implementation 中。
func NewMFASubject(sessions sso.Store) MFASubjectResolver {
	return NewSubjectResolver(sessions, nil)
}

// mfaError 把因子校验错误映射为精确响应。
//
// 已知业务错误（未绑定/验证码错误）保持 4xx 可诊断；其余一律 503 ——
// 认证器状态、时间步使用状态或恢复码消费结果无法确认时，既不能报 500
// （暗示代码缺陷），也不能报 400（暗示用户输错），更不能降级为密码认证。
func mfaError(err error) error {
	switch {
	case errors.Is(err, mfa.ErrNotEnrolled):
		return response.NewAPIError(response.CodeMFANotEnrolled,
			"no usable authenticator for this account", nil)
	case errors.Is(err, mfa.ErrInvalidCode):
		return response.NewAPIError(response.CodeValidation, "invalid verification code", nil)
	default:
		var api *response.APIError
		if errors.As(err, &api) {
			return api
		}
		return response.NewAPIError(response.CodeStateUnavailable,
			"authenticator state temporarily unavailable",
			map[string]any{"reason": "verification_state_unknown"})
	}
}

func invalidMFAChallenge() error {
	return response.NewAPIError(response.CodeInvalidMFAChallenge, "invalid or expired MFA challenge", nil)
}

// failComplete 把完成路径的错误交给 HTTP surface；成功路径由模块自己渲染。
func (r *Router) failComplete(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	response.Fail(w, err)
	return true
}

// verifyMfa 接受两种互斥身份来源：
//   - mfa_token 非空：登录阶段待完成事务路径（可能停在「还差因子」或「受限绑定」）；
//   - mfa_token 为空：既有 SSO 会话补充认证（step-up）路径，身份来自 Cookie。
func (r *Router) verifyMfa(c *gin.Context) {
	w, req := c.Writer, c.Request
	var in struct {
		Code     string `json:"code"`
		MFAToken string `json:"mfa_token,omitempty"`
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	code := strings.TrimSpace(in.Code)
	mfaToken := strings.TrimSpace(in.MFAToken)

	if mfaToken != "" {
		r.verifyMfaTransaction(w, req, code, mfaToken)
		return
	}
	r.verifyMfaStepUp(w, req, code)
}

// verifyMfaStepUp 在既有会话上补充认证，并把新证据写回会话。
//
// 只返回 {verified:true} 会让「验证成功」停留在响应里：会话仍然只证明密码，
// 后续 authorize/资源访问看到的还是旧保证。因此成功即重签会话（代际与证据同源）。
func (r *Router) verifyMfaStepUp(w http.ResponseWriter, req *http.Request, code string) {
	// 先解析主体：未登录/会话无效应当是 401，而不是「签发器未装配」的 500。
	subject, apiErr := r.mfaSubject.Resolve(req, SubjectSessionOnly)
	if apiErr != nil {
		response.Fail(w, apiErr)
		return
	}
	if code == "" {
		response.Fail(w, response.NewAPIError(response.CodeValidation, "code is required", nil))
		return
	}
	sess := subject.Session
	if sess == nil {
		response.Fail(w, response.NewAPIError(response.CodeUnauthorized, "SSO session required", nil))
		return
	}
	// 动态码校验之前先扣 per-user 额度：路由级 IP 限流挡不住换 IP 猜码，
	// 而这里按账号计数，跨实例、跨会话共享同一份额度。
	if err := r.stepUpBudget(req.Context(), subject.TenantID, subject.UserID); err != nil {
		response.Fail(w, err)
		return
	}
	ctx := withRequestDevice(domain.WithTenant(req.Context(), subject.TenantID), req)
	reissued, err := r.completionModule.ReissueStepUp(ctx,
		subject.TenantID, subject.UserID, sess.AuthContext(), code, r.surface.CookieSecure(req))
	if r.failComplete(w, err) {
		return
	}
	writeReissuedSession(w, reissued, map[string]any{"verified": true})
}

// stepUpBudget 扣一次 step-up 动态码的 per-user 尝试额度。
//
// 额度耗尽返回 429 而不是 401/400：它描述的是「尝试过于频繁」，与凭据是否正确
// 无关；把它折成凭据错误会让客户端继续猜，也掩盖了真实的限流原因。
// 限流器故障 fail-closed 503 —— 无法确认额度时不能放行无上限的猜码。
func (r *Router) stepUpBudget(ctx context.Context, tenantID, userID string) error {
	identity := tenantID + ":" + userID
	allowed, err := r.limiter.Allow(ctx, ratelimit.ScopeMFAStepUp, identity)
	if err != nil {
		return response.NewAPIError(response.CodeStateUnavailable,
			"rate limiter unavailable", map[string]any{"scope": ratelimit.ScopeMFAStepUp})
	}
	if !allowed {
		return response.NewAPIError(response.CodeTooManyRequests,
			"too many verification attempts", map[string]any{"scope": ratelimit.ScopeMFAStepUp})
	}
	return nil
}

// verifyMfaTransaction 是登录阶段待完成事务路径。
// 顺序：准入 → 原子消费 → 租户归属比对 → 按目的验证 → 当前策略判定 → 交付。
func (r *Router) verifyMfaTransaction(w http.ResponseWriter, req *http.Request, code, mfaToken string) {
	// 纯本地校验先做：畸形请求应以 400 拒绝，而不是先打一次租户准入。
	if code == "" {
		response.Fail(w, response.NewAPIError(response.CodeValidation, "code is required", nil))
		return
	}
	ticket, err := r.sessionIss.Admit(req.Context(), r.surface.TenantID(req))
	if err != nil {
		response.Fail(w, err) // 400/403/503 原样上抛，fail-closed。
		return
	}
	tenantID := ticket.TenantID()
	challenge, err := r.challenges.Consume(req.Context(), mfaToken)
	if err != nil {
		r.failChallengeConsume(w, err)
		return
	}
	// 挑战绑定的是服务端写入的租户；header 伪造不得越权定位他人用户。
	if challenge.TenantID != tenantID {
		response.Fail(w, invalidMFAChallenge())
		return
	}
	ctx := withRequestDevice(domain.WithTenant(req.Context(), tenantID), req)
	secure := r.surface.CookieSecure(req)
	complete := r.completionModule
	// 因子使用之前先确认原认证代际仍有效：旧事务不能借新的账号状态复活。
	if err := complete.ValidateOriginal(ctx, challenge.AuthContext()); err != nil {
		r.failComplete(w, err)
		return
	}

	// 受限绑定事务由 ConfirmEnrollment 独占（含已确认但待交付的重试）；其余事务先取得证据再交付。
	if challenge.PurposeOrDefault() == mfachallenge.PurposeEnroll {
		delivery, err := complete.ConfirmEnrollment(ctx, ticket, challenge, mfaToken, code, secure)
		if r.failComplete(w, err) {
			return
		}
		writeLoginDelivery(w, delivery, map[string]any{"verified": true})
		return
	}
	subject, decision, err := complete.Evidence(ctx, challenge, code)
	if errors.Is(err, mfa.ErrInvalidCode) {
		r.failComplete(w, complete.Retry(ctx, challenge, err))
		return
	}
	if err != nil {
		r.failComplete(w, err)
		return
	}
	if decision.State == authn.StateNeedsEnrollment {
		r.failComplete(w, complete.RequireEnrollment(ctx, subject, challenge.Binding))
		return
	}
	delivery, err := complete.Complete(ctx, ticket, challenge, mfaToken, subject, secure)
	if r.failComplete(w, err) {
		return
	}
	writeLoginDelivery(w, delivery, map[string]any{"verified": true})
}

func writeReissuedSession(w http.ResponseWriter, reissued reissuedSession, extra map[string]any) {
	reissued.Issued.Write(w)
	data := map[string]any{"assurance": reissued.Assurance, "expires_at": reissued.Issued.Session.ExpiresAt}
	for k, v := range extra {
		data[k] = v
	}
	response.OK(w, data)
}

// failChallengeConsume 把消费失败映射为精确错误：
// ErrInvalidChallenge → 401 统一文案；*APIError 原样透传；未知错误 fail-closed 503。
//
// 用 errors.As 而非类型断言：被 %w 包装过的 *APIError 必须保留它自己的状态码，
// 否则一次「限流/冲突」的精确语义会在传输层退化成通用的 503。
func (r *Router) failChallengeConsume(w http.ResponseWriter, err error) {
	if errors.Is(err, mfachallenge.ErrInvalidChallenge) {
		response.Fail(w, invalidMFAChallenge())
		return
	}
	var api *response.APIError
	if errors.As(err, &api) {
		response.Fail(w, api)
		return
	}
	response.Fail(w, response.NewAPIError(response.CodeStateUnavailable,
		"MFA challenge store temporarily unavailable",
		map[string]any{"reason": "backend_unavailable"}))
}

// enrollMfa 为当前主体绑定 TOTP，返回密钥与恢复码供前端展示。
//
// 接受两种身份来源：已登录会话（普通绑定）与受限事务（首登强制绑定/恢复重绑）。
// 受限事务只能执行绑定动作，绑定本身不产生任何登录凭据。
func (r *Router) enrollMfa(c *gin.Context) {
	w, req := c.Writer, c.Request
	var in struct {
		MFAToken string `json:"mfa_token,omitempty"`
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	tenantID, userID, err := r.enrollmentSubject(req, in.MFAToken)
	if err != nil {
		response.Fail(w, err)
		return
	}
	ctx := domain.WithTenant(req.Context(), tenantID)
	// 自助绑定由统一 authcompletion 校验因子策略（与 WebAuthn 注册共用同一 seam）。
	if err := r.auth.Completion().CheckFactorAllowed(ctx, tenantID, userID, domain.OrgMFAFactorTOTP); err != nil {
		response.Fail(w, err)
		return
	}
	enrollment, err := r.mfa.Enroll(ctx, tenantID, userID, userID)
	if err != nil {
		response.Fail(w, mfaError(err))
		return
	}
	response.OK(w, enrollment)
}

// enrollmentSubject 解析「谁在绑定认证器」：受限事务优先，其次已登录会话。
//
// 受限事务与 verify/confirm 走同一套前置校验：租户准入 → 事务归属比对 →
// 原认证代际仍然有效。绑定虽然不交付任何凭据，但它会改写账号的认证器状态，
// 因此旧事务不能借新的账号状态继续绑定，header 伪造也不能越权定位他人用户。
func (r *Router) enrollmentSubject(req *http.Request, mfaToken string) (string, string, error) {
	if mfaToken != "" {
		ticket, err := r.sessionIss.Admit(req.Context(), r.surface.TenantID(req))
		if err != nil {
			return "", "", err // 400/403/503 原样上抛，fail-closed。
		}
		challenge, err := r.restrictedChallenge(req.Context(), mfaToken)
		if err != nil {
			return "", "", err
		}
		// 挑战绑定的是服务端写入的租户；header 伪造不得越权定位他人用户。
		if challenge.TenantID != ticket.TenantID() {
			return "", "", invalidMFAChallenge()
		}
		// 绑定会改写账号状态：因子绑定之前先确认原认证代际仍有效。
		ctx := domain.WithTenant(req.Context(), ticket.TenantID())
		if err := r.completionModule.ValidateOriginal(ctx, challenge.AuthContext()); err != nil {
			return "", "", err
		}
		return challenge.TenantID, challenge.UserID, nil
	}
	subject, apiErr := r.mfaSubject.Resolve(req, SubjectSessionOnly)
	if apiErr != nil {
		return "", "", apiErr
	}
	return subject.TenantID, subject.UserID, nil
}

// restrictedChallenge 读取受限事务（不消费）：绑定是非终结动作，
// 只有确认首码才终结事务。非受限事务不能用于绑定。
func (r *Router) restrictedChallenge(ctx context.Context, token string) (mfachallenge.Challenge, error) {
	challenge, err := r.challenges.Inspect(ctx, token)
	if err != nil {
		return mfachallenge.Challenge{}, err
	}
	return challenge, r.completionModule.AllowEnrollment(challenge)
}

// confirmMfa 确认待确认认证器（首码校验）。
//
// 会话路径：确认后凭据代际递增，旧会话随即失效，因此必须用新的认证事实重签。
// 受限路径：确认即完成受限事务，按当前策略判定后交付。
func (r *Router) confirmMfa(c *gin.Context) {
	w, req := c.Writer, c.Request
	var in struct {
		Code     string `json:"code"`
		MFAToken string `json:"mfa_token,omitempty"`
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	code := strings.TrimSpace(in.Code)
	if code == "" {
		response.Fail(w, response.NewAPIError(response.CodeValidation, "code is required", nil))
		return
	}

	if in.MFAToken != "" {
		ticket, err := r.sessionIss.Admit(req.Context(), r.surface.TenantID(req))
		if err != nil {
			response.Fail(w, err)
			return
		}
		challenge, err := r.challenges.Consume(req.Context(), in.MFAToken)
		if err != nil {
			r.failChallengeConsume(w, err)
			return
		}
		if challenge.TenantID != ticket.TenantID() {
			response.Fail(w, invalidMFAChallenge())
			return
		}
		ctx := withRequestDevice(domain.WithTenant(req.Context(), ticket.TenantID()), req)
		delivery, err := r.completionModule.ConfirmEnrollment(ctx, ticket, challenge, in.MFAToken, code, r.surface.CookieSecure(req))
		if r.failComplete(w, err) {
			return
		}
		writeLoginDelivery(w, delivery, map[string]any{"verified": true})
		return
	}

	subject, apiErr := r.mfaSubject.Resolve(req, SubjectSessionOnly)
	if apiErr != nil {
		response.Fail(w, apiErr)
		return
	}
	sess := subject.Session
	if sess == nil {
		response.Fail(w, response.NewAPIError(response.CodeUnauthorized, "SSO session required", nil))
		return
	}
	// 会话路径确认首码同样按账号扣减限流额度，防止换 IP 暴力猜码。
	if err := r.stepUpBudget(req.Context(), subject.TenantID, subject.UserID); err != nil {
		response.Fail(w, err)
		return
	}
	ctx := withRequestDevice(domain.WithTenant(req.Context(), subject.TenantID), req)
	reissued, err := r.completionModule.ConfirmSession(ctx, subject.TenantID, subject.UserID,
		sess.AuthContext(), code, r.surface.CookieSecure(req))
	if r.failComplete(w, err) {
		return
	}
	writeReissuedSession(w, reissued, map[string]any{"confirmed": true})
}

type mfaManagerSelfService interface {
	Status(ctx context.Context, tenantID, userID string) (mfa.Status, error)
	Disable(ctx context.Context, tenantID, userID string) error
	VerifyTOTPOnly(ctx context.Context, tenantID, userID, code string) error
	RegenerateRecoveryCodes(ctx context.Context, tenantID, userID string) ([]string, error)
}

// mfaStatus 返回当前登录用户的 TOTP 状态与剩余恢复码数量（不含密钥或恢复码明文）。
func (r *Router) mfaStatus(c *gin.Context) {
	w, req := c.Writer, c.Request
	subject, apiErr := r.mfaSubject.Resolve(req, SubjectSessionOnly)
	if apiErr != nil {
		response.Fail(w, apiErr)
		return
	}
	mgr, ok := r.mfa.(mfaManagerSelfService)
	if !ok {
		response.Fail(w, response.NewAPIError(response.CodeStateUnavailable, "MFA status is unavailable", nil))
		return
	}
	ctx := domain.WithTenant(req.Context(), subject.TenantID)
	status, err := mgr.Status(ctx, subject.TenantID, subject.UserID)
	if err != nil {
		response.Fail(w, mfaError(err))
		return
	}
	mfaRequired := false
	if decision, decErr := r.auth.Decide(ctx, subject.Session.AuthContext(), false); decErr == nil {
		mfaRequired = decision.State == authn.StateNeedsFactor || decision.State == authn.StateNeedsEnrollment
	}
	response.OK(w, map[string]any{
		"totp_enabled":             status.Enabled,
		"totp_pending":             status.Pending,
		"recovery_codes_remaining": status.RecoveryCodesRemaining,
		"mfa_required":             mfaRequired,
	})
}

// disableMfa 允许已登录用户在提供当前 TOTP 动态码确认后自助关闭 TOTP。
// 若租户/组织策略强制 MFA 且关闭后会失去唯一可用因子，则返回 409 拒绝关闭。
func (r *Router) disableMfa(c *gin.Context) {
	w, req := c.Writer, c.Request
	subject, apiErr := r.mfaSubject.Resolve(req, SubjectSessionOnly)
	if apiErr != nil {
		response.Fail(w, apiErr)
		return
	}
	if subject.Session == nil {
		response.Fail(w, response.NewAPIError(response.CodeUnauthorized, "SSO session required", nil))
		return
	}
	var in struct {
		Code string `json:"code"`
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	code := strings.TrimSpace(in.Code)
	if code == "" {
		response.Fail(w, response.NewAPIError(response.CodeValidation, "code is required", nil))
		return
	}
	if err := r.stepUpBudget(req.Context(), subject.TenantID, subject.UserID); err != nil {
		response.Fail(w, err)
		return
	}
	mgr, ok := r.mfa.(mfaManagerSelfService)
	if !ok {
		response.Fail(w, response.NewAPIError(response.CodeStateUnavailable, "MFA disable is unavailable", nil))
		return
	}
	ctx := withRequestDevice(domain.WithTenant(req.Context(), subject.TenantID), req)
	// 先校验动态 TOTP 码（不接受恢复码）。
	if err := mgr.VerifyTOTPOnly(ctx, subject.TenantID, subject.UserID, code); err != nil {
		response.Fail(w, mfaError(err))
		return
	}
	// 检查租户/组织策略是否允许无 TOTP 运行：模拟仅密码上下文判定策略要求。
	pwdOnly := subject.Session.AuthContext().Without(authn.MethodTOTP).Without(authn.MethodRecoveryCode)
	if decision, decErr := r.auth.Decide(ctx, pwdOnly, false); decErr != nil {
		response.Fail(w, decErr)
		return
	} else if (decision.State == authn.StateNeedsFactor || decision.State == authn.StateNeedsEnrollment) &&
		!hasOtherFactor(decision.Available, authn.FactorTOTP) {
		response.Fail(w, response.NewAPIError(response.CodeConflict,
			"MFA is required by policy; enroll another factor before disabling TOTP", nil))
		return
	}
	if err := mgr.Disable(ctx, subject.TenantID, subject.UserID); err != nil {
		response.Fail(w, mfaError(err))
		return
	}
	// Disable 递增了 credential_version：用最新代际重签当前会话（去掉 TOTP 证据）。
	reissued, err := r.completionModule.ReissueSession(ctx, subject.TenantID, subject.UserID,
		pwdOnly, true, r.surface.CookieSecure(req))
	if r.failComplete(w, err) {
		return
	}
	writeReissuedSession(w, reissued, map[string]any{"disabled": true})
}

func hasOtherFactor(factors []string, excluding string) bool {
	for _, f := range factors {
		if !strings.EqualFold(strings.TrimSpace(f), excluding) && strings.TrimSpace(f) != "" {
			return true
		}
	}
	return false
}

// regenerateRecoveryCodes 在验证当前 TOTP 动态码后撤销旧恢复码并生成新批次。
func (r *Router) regenerateRecoveryCodes(c *gin.Context) {
	w, req := c.Writer, c.Request
	subject, apiErr := r.mfaSubject.Resolve(req, SubjectSessionOnly)
	if apiErr != nil {
		response.Fail(w, apiErr)
		return
	}
	if subject.Session == nil {
		response.Fail(w, response.NewAPIError(response.CodeUnauthorized, "SSO session required", nil))
		return
	}
	var in struct {
		Code string `json:"code"`
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	code := strings.TrimSpace(in.Code)
	if code == "" {
		response.Fail(w, response.NewAPIError(response.CodeValidation, "code is required", nil))
		return
	}
	if err := r.stepUpBudget(req.Context(), subject.TenantID, subject.UserID); err != nil {
		response.Fail(w, err)
		return
	}
	mgr, ok := r.mfa.(mfaManagerSelfService)
	if !ok {
		response.Fail(w, response.NewAPIError(response.CodeStateUnavailable, "MFA recovery regeneration is unavailable", nil))
		return
	}
	ctx := domain.WithTenant(req.Context(), subject.TenantID)
	if err := mgr.VerifyTOTPOnly(ctx, subject.TenantID, subject.UserID, code); err != nil {
		response.Fail(w, mfaError(err))
		return
	}
	codes, err := mgr.RegenerateRecoveryCodes(ctx, subject.TenantID, subject.UserID)
	if err != nil {
		response.Fail(w, mfaError(err))
		return
	}
	response.OK(w, map[string]any{"recovery_codes": codes})
}

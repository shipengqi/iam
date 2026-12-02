package handler

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// mfaVerifier 封装真实 MFA 校验：按租户与用户校验 TOTP/恢复码，并管理绑定。
// 用接口而非直接依赖 *mfa.Manager，便于测试与渐进接入。
type mfaVerifier interface {
	Verify(ctx context.Context, tenantID, userID, code string) error
	// VerifyFactor 返回本次真实使用的认证方法（otp / recovery）。
	// 恢复码只允许进入受限恢复，因此调用方必须能区分两者。
	VerifyFactor(ctx context.Context, tenantID, userID, code string) (string, error)
	Enroll(ctx context.Context, tenantID, userID, accountName string) (*mfa.Enrollment, error)
}

// mfaSubjectResolver 由统一的 SubjectResolver 满足：MFA step-up 只接受 SSO 会话信任级别。
type mfaSubjectResolver interface {
	Resolve(req *http.Request, policy SubjectPolicy) (*Subject, *response.APIError)
}

// NewMFASubject 构造 MFA 主体解析器，委托给认证域统一的 SubjectResolver。
// 保留此构造函数以兼容现有装配与测试；信任规则集中在其 implementation 中。
func NewMFASubject(sessions sso.Store) mfaSubjectResolver {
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

// verifyMfa 接受两种互斥身份来源：
//   - mfa_token 非空：登录阶段待完成事务路径（可能停在「还差因子」或「受限绑定」）；
//   - mfa_token 为空：既有 SSO 会话补充认证（step-up）路径，身份来自 Cookie。
func (r *Router) verifyMfa(c *gin.Context) {
	w, req := c.Writer, c.Request
	if r.mfa == nil {
		response.Fail(w, response.NewAPIError(response.CodeInternal,
			"MFA verification is not connected yet", map[string]string{"next": "wire mfa.Manager.SecretStore"}))
		return
	}
	var in struct {
		Code     string `json:"code"`
		MFAToken string `json:"mfa_token,omitempty"`
	}
	if err := decodeJSON(req, &in); err != nil {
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
	if r.mfaSubject == nil {
		response.Fail(w, response.NewAPIError(response.CodeInternal, "MFA subject resolver is not connected yet", nil))
		return
	}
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
	if r.sessionIss == nil {
		response.Fail(w, response.NewAPIError(response.CodeStateUnavailable, "session issuance is not configured", nil))
		return
	}
	ctx := domain.WithTenant(req.Context(), subject.TenantID)
	method, err := r.mfa.VerifyFactor(ctx, subject.TenantID, subject.UserID, code)
	if err != nil {
		response.Fail(w, mfaError(err))
		return
	}
	if method == authn.MethodRecoveryCode {
		// 恢复码只授权「重新绑定」：即使已登录，也不能把当前会话升级为 MFA。
		r.failWithRestricted(ctx, w, response.CodeMFARecoveryRequired,
			sess.AuthContext().Verified(method, time.Now().UTC(), false), nil)
		return
	}
	upgraded := sess.AuthContext().Verified(method, time.Now().UTC(), false)
	r.reissueWithEvidence(w, req, ctx, subject, upgraded, map[string]any{"verified": true})
}

// verifyMfaTransaction 是登录阶段待完成事务路径。
// 顺序：准入 → 原子消费 → 租户归属比对 → 按目的验证 → 当前策略判定 → 交付。
func (r *Router) verifyMfaTransaction(w http.ResponseWriter, req *http.Request, code, mfaToken string) {
	if r.challenges == nil || r.sessionIss == nil {
		response.Fail(w, response.NewAPIError(response.CodeStateUnavailable,
			"MFA challenge store or session issuance not configured", nil))
		return
	}
	// 纯本地校验先做：畸形请求应以 400 拒绝，而不是先打一次租户准入。
	if code == "" {
		response.Fail(w, response.NewAPIError(response.CodeValidation, "code is required", nil))
		return
	}
	ticket, err := r.sessionIss.Admit(req.Context(), req.Header.Get("X-Tenant-ID"))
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
	ctx := domain.WithTenant(req.Context(), tenantID)

	// 同次事务已完成验证：只做签发，不重新消费 TOTP 时间步或恢复码。
	if challenge.Verified {
		r.completeTransaction(ctx, w, req, ticket, challenge, mfaToken, challenge.AuthContext())
		return
	}

	if challenge.PurposeOrDefault() == mfachallenge.PurposeEnroll {
		r.completeEnrollment(ctx, w, req, ticket, challenge, mfaToken, code)
		return
	}

	method, err := r.mfa.VerifyFactor(ctx, tenantID, challenge.UserID, code)
	if err != nil {
		if errors.Is(err, mfa.ErrInvalidCode) {
			r.retryChallenge(ctx, w, challenge, err)
			return
		}
		if errors.Is(err, mfa.ErrNotEnrolled) {
			// 策略要求因子但用户没有可用因子：转入受限绑定，不再返回「联系管理员」死锁。
			r.failWithRestricted(ctx, w, response.CodeMFAEnrollmentRequired, challenge.AuthContext(), challenge.Binding)
			return
		}
		response.Fail(w, mfaError(err))
		return
	}
	subject := challenge.AuthContext().Verified(method, time.Now().UTC(), false)
	if method == authn.MethodRecoveryCode {
		// 恢复码成功：进入受限恢复，重新绑定并确认认证器后才取得完整凭据。
		r.failWithRestricted(ctx, w, response.CodeMFARecoveryRequired, subject, challenge.Binding)
		return
	}
	r.completeTransaction(ctx, w, req, ticket, challenge, mfaToken, subject)
}

// completeEnrollment 处理受限绑定/恢复事务的首码确认。
//
// 确认会启用认证器并递增凭据代际，因此完成后的上下文必须使用新的代际；
// 恢复码只授权重新绑定，最终证据是「密码 + 新因子」，恢复码被移除。
func (r *Router) completeEnrollment(ctx context.Context, w http.ResponseWriter, req *http.Request,
	ticket sessionTicket, challenge mfachallenge.Challenge, mfaToken, code string) {
	confirmer, ok := r.mfa.(interface {
		Confirm(context.Context, string, string, string) error
	})
	if !ok {
		response.Fail(w, response.NewAPIError(response.CodeStateUnavailable, "MFA confirmation is unavailable", nil))
		return
	}
	if err := confirmer.Confirm(ctx, challenge.TenantID, challenge.UserID, code); err != nil {
		if errors.Is(err, mfa.ErrInvalidCode) {
			r.retryChallenge(ctx, w, challenge, err)
			return
		}
		response.Fail(w, mfaError(err))
		return
	}
	// 代际已递增：用权威账号状态建立完成上下文，绝不沿用旧代际。
	user, err := r.auth.UserByID(ctx, challenge.UserID)
	if err != nil {
		response.Fail(w, err)
		return
	}
	subject := challenge.AuthContext().
		Without(authn.MethodRecoveryCode).
		Verified(authn.MethodTOTP, time.Now().UTC(), false)
	subject.CredentialVersion = user.CredentialVersion
	r.completeTransaction(ctx, w, req, ticket, challenge, mfaToken, subject)
}

// completeTransaction 按当前策略判定并交付（会话或一次性授权事务）。
func (r *Router) completeTransaction(ctx context.Context, w http.ResponseWriter, req *http.Request,
	ticket sessionTicket, challenge mfachallenge.Challenge, mfaToken string, subject authn.Context) {
	user, err := r.auth.UserByID(ctx, subject.UserID)
	if err != nil {
		response.Fail(w, err)
		return
	}
	subject.CredentialVersion = user.CredentialVersion
	decision, err := r.auth.Decide(ctx, subject, user.MFARequired)
	if err != nil {
		response.Fail(w, err)
		return
	}
	if !decision.Complete() {
		// 事务期间策略或因子状态变化：仍不得签发完整凭据，回到对应受限状态。
		code := response.CodeNeedsMFA
		if decision.State == authn.StateNeedsEnrollment {
			code = response.CodeMFAEnrollmentRequired
		}
		r.failWithRestricted(ctx, w, code, subject, challenge.Binding)
		return
	}
	// 先固化「已完成验证」事实：签发失败时同一次重试只做签发，不重复消费因子。
	// 写回的是本次真实证据（含新因子与最新代际），否则重试会按旧证据判定为未完成。
	verified := challenge
	verified.Methods = subject.Methods
	verified.AuthTime = subject.AuthTime
	verified.UserVerified = subject.UserVerified
	verified.CredentialVersion = subject.CredentialVersion
	if err := r.challenges.MarkVerified(ctx, mfaToken, verified); err != nil {
		response.Fail(w, err)
		return
	}
	delivery, err := deliverLogin(ctx, r.sessionIss, ticket.TenantID(), subject,
		challenge.Binding, r.issuer, r.cookieSecure(req))
	if err != nil {
		response.Fail(w, err)
		return
	}
	// 凭据已交付：作废事务，使验证事实不能继续重放。
	_ = r.challenges.Clear(ctx, mfaToken)
	writeLoginDelivery(w, delivery, map[string]any{"verified": true})
}

// failWithRestricted 签发受限事务并返回对应错误码（不签发任何完整凭据）。
// binding 沿用原授权请求条件：受限流程结束后仍能完成同一个授权事务。
func (r *Router) failWithRestricted(ctx context.Context, w http.ResponseWriter, code string,
	subject authn.Context, binding *authtxnBinding) {
	token, err := r.challenges.IssueTransaction(ctx, mfachallenge.Challenge{
		TenantID: subject.TenantID, UserID: subject.UserID,
		CredentialVersion: subject.CredentialVersion,
		Purpose:           mfachallenge.PurposeEnroll,
		Methods:           subject.Methods, AuthTime: subject.AuthTime, UserVerified: subject.UserVerified,
		Binding: binding,
	})
	if err != nil {
		response.Fail(w, err)
		return
	}
	message := "multi-factor authentication must be bound before this account can sign in"
	if code == response.CodeMFARecoveryRequired {
		message = "recovery code accepted; rebind an authenticator to finish signing in"
	}
	response.Fail(w, response.NewAPIError(code, message, map[string]any{
		"mfa_token":         token,
		"expires_in":        mfachallenge.ExpiresInSeconds,
		"purpose":           mfachallenge.PurposeEnroll,
		"available_factors": []string{authn.FactorTOTP, authn.FactorWebAuthn},
	}))
}

// retryChallenge 在验证码错误时重签带已用次数的新 token，供前端续试；
// 达到上限返回 401，必须重新输密码。
func (r *Router) retryChallenge(ctx context.Context, w http.ResponseWriter, challenge mfachallenge.Challenge, cause error) {
	if challenge.Attempts+1 >= mfachallenge.MaxAttempts {
		response.Fail(w, invalidMFAChallenge())
		return
	}
	retry := challenge
	retry.Attempts = challenge.Attempts + 1
	retry.Verified = false
	retryToken, err := r.challenges.Reissue(ctx, retry)
	if err != nil {
		response.Fail(w, err)
		return
	}
	fail := mfaError(cause)
	if apiErr, ok := fail.(*response.APIError); ok {
		apiErr.Details = map[string]any{
			"mfa_token":     retryToken,
			"attempts_left": mfachallenge.MaxAttempts - challenge.Attempts - 1,
		}
	}
	response.Fail(w, fail)
}

// reissueWithEvidence 用新的认证事实重签会话（补充认证/确认认证器后）。
func (r *Router) reissueWithEvidence(w http.ResponseWriter, req *http.Request, ctx context.Context,
	subject *Subject, upgraded authn.Context, extra map[string]any) {
	user, err := r.auth.UserByID(ctx, subject.UserID)
	if err != nil {
		response.Fail(w, err)
		return
	}
	upgraded.CredentialVersion = user.CredentialVersion
	decision, err := r.auth.Decide(ctx, upgraded, user.MFARequired)
	if err != nil {
		response.Fail(w, err)
		return
	}
	ticket, err := r.sessionIss.Admit(req.Context(), subject.TenantID)
	if err != nil {
		response.Fail(w, err)
		return
	}
	issued, err := r.sessionIss.Issue(ctx, ticket, upgraded, r.cookieSecure(req))
	if err != nil {
		response.Fail(w, err)
		return
	}
	issued.Write(w)
	data := map[string]any{"assurance": decision.Assurance, "expires_at": issued.Session.ExpiresAt}
	for k, v := range extra {
		data[k] = v
	}
	response.OK(w, data)
}

// failChallengeConsume 把消费失败映射为精确错误：
// ErrInvalidChallenge → 401 统一文案；*APIError 原样透传；未知错误 fail-closed 503。
func (r *Router) failChallengeConsume(w http.ResponseWriter, err error) {
	if errors.Is(err, mfachallenge.ErrInvalidChallenge) {
		response.Fail(w, invalidMFAChallenge())
		return
	}
	if api, ok := err.(*response.APIError); ok {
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
	if r.mfa == nil {
		response.Fail(w, response.NewAPIError(response.CodeInternal, "MFA enrollment is not connected yet", nil))
		return
	}
	var in struct {
		MFAToken string `json:"mfa_token,omitempty"`
	}
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	tenantID, userID, err := r.enrollmentSubject(req, in.MFAToken)
	if err != nil {
		response.Fail(w, err)
		return
	}
	ctx := domain.WithTenant(req.Context(), tenantID)
	enrollment, err := r.mfa.Enroll(ctx, tenantID, userID, userID)
	if err != nil {
		response.Fail(w, mfaError(err))
		return
	}
	response.OK(w, enrollment)
}

// enrollmentSubject 解析「谁在绑定认证器」：受限事务优先，其次已登录会话。
func (r *Router) enrollmentSubject(req *http.Request, mfaToken string) (string, string, error) {
	if mfaToken != "" {
		challenge, err := r.restrictedChallenge(req.Context(), mfaToken)
		if err != nil {
			return "", "", err
		}
		return challenge.TenantID, challenge.UserID, nil
	}
	if r.mfaSubject == nil {
		return "", "", response.NewAPIError(response.CodeInternal, "MFA subject resolver is not connected yet", nil)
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
	if r.challenges == nil {
		return mfachallenge.Challenge{}, response.NewAPIError(response.CodeStateUnavailable,
			"MFA challenge store not configured", nil)
	}
	challenge, err := r.challenges.Inspect(ctx, token)
	if err != nil {
		return mfachallenge.Challenge{}, err
	}
	if !challenge.Restricted() {
		return mfachallenge.Challenge{}, response.NewAPIError(response.CodeForbidden,
			"this transaction does not allow enrollment", nil)
	}
	return challenge, nil
}

// confirmMfa 确认待确认认证器（首码校验）。
//
// 会话路径：确认后凭据代际递增，旧会话随即失效，因此必须用新的认证事实重签。
// 受限路径：确认即完成受限事务，按当前策略判定后交付。
func (r *Router) confirmMfa(c *gin.Context) {
	w, req := c.Writer, c.Request
	confirmer, ok := r.mfa.(interface {
		Confirm(context.Context, string, string, string) error
	})
	if !ok {
		response.Fail(w, response.NewAPIError(response.CodeStateUnavailable, "MFA confirmation is unavailable", nil))
		return
	}
	var in struct {
		Code     string `json:"code"`
		MFAToken string `json:"mfa_token,omitempty"`
	}
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	code := strings.TrimSpace(in.Code)
	if code == "" {
		response.Fail(w, response.NewAPIError(response.CodeValidation, "code is required", nil))
		return
	}

	if in.MFAToken != "" {
		if r.sessionIss == nil {
			response.Fail(w, response.NewAPIError(response.CodeStateUnavailable, "session issuance is not configured", nil))
			return
		}
		ticket, err := r.sessionIss.Admit(req.Context(), req.Header.Get("X-Tenant-ID"))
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
		if challenge.PurposeOrDefault() != mfachallenge.PurposeEnroll {
			response.Fail(w, response.NewAPIError(response.CodeForbidden,
				"this transaction does not allow enrollment", nil))
			return
		}
		ctx := domain.WithTenant(req.Context(), ticket.TenantID())
		r.completeEnrollment(ctx, w, req, ticket, challenge, in.MFAToken, code)
		return
	}

	if r.mfaSubject == nil || r.sessionIss == nil {
		response.Fail(w, response.NewAPIError(response.CodeStateUnavailable, "MFA confirmation is unavailable", nil))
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
	ctx := domain.WithTenant(req.Context(), subject.TenantID)
	if err := confirmer.Confirm(ctx, subject.TenantID, subject.UserID, code); err != nil {
		response.Fail(w, mfaError(err))
		return
	}
	upgraded := sess.AuthContext().Verified(authn.MethodTOTP, time.Now().UTC(), false)
	r.reissueWithEvidence(w, req, ctx, subject, upgraded, map[string]any{"confirmed": true})
}

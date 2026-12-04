package handler

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/pending"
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

// completion 返回 MFA 完成状态机；五个入口共用同一实例，装配仍由现有字段提供。
func (r *Router) completion() *mfaComplete {
	if r.completionModule == nil {
		r.completionModule = newMFAComplete(r.auth, r.mfa, r.challenges, r.sessionIss, r.surface, r.issuer)
	}
	return r.completionModule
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
	if r.mfa == nil {
		response.Fail(w, response.NewAPIError(response.CodeInternal,
			"MFA verification is not connected yet", map[string]string{"next": "wire mfa.Manager.SecretStore"}))
		return
	}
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
	r.failComplete(w, r.completion().ReissueStepUp(ctx, w, req,
		subject.TenantID, subject.UserID, sess.AuthContext(), code, map[string]any{"verified": true}))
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
	ctx := domain.WithTenant(req.Context(), tenantID)
	complete := r.completion()
	// 因子使用之前先确认原认证代际仍有效：旧事务不能借新的账号状态复活。
	if err := complete.ValidateOriginal(ctx, challenge.AuthContext()); err != nil {
		r.failComplete(w, err)
		return
	}

	// 受限绑定事务由 ConfirmEnrollment 独占；其余事务先取得证据再交付。
	if !challenge.Verified && challenge.PurposeOrDefault() == mfachallenge.PurposeEnroll {
		r.failComplete(w, complete.ConfirmEnrollment(ctx, w, req, ticket, challenge, mfaToken, code))
		return
	}
	subject, decision, err := complete.Evidence(ctx, challenge, code)
	if errors.Is(err, mfa.ErrInvalidCode) {
		r.failComplete(w, complete.Retry(ctx, w, challenge, err))
		return
	}
	if err != nil {
		r.failComplete(w, err)
		return
	}
	if !decision.Complete() {
		// 策略要求因子但用户没有可用因子，或本次用了恢复码：
		// 只进入受限绑定/恢复，绝不签发完整凭据。
		response.Fail(w, pending.Begin(ctx, r.challenges, subject, challenge.Binding, decision))
		return
	}
	r.failComplete(w, complete.Complete(ctx, w, req, ticket, challenge, mfaToken, subject))
}

func containsFactor(factors []string, want string) bool {
	for _, f := range factors {
		if f == want {
			return true
		}
	}
	return false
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
	// 自助绑定也受策略约束：策略禁止的因子不能绑定，否则用户会得到一个
	// 永远无法通过判定的认证器。策略读不到就 503，不猜「允许」。
	if r.auth != nil {
		policy, policyErr := r.auth.MFAPolicyFor(ctx, tenantID, userID)
		if policyErr != nil {
			response.Fail(w, policyErr)
			return
		}
		if !containsFactor(policy.AllowedFactors, domain.OrgMFAFactorTOTP) {
			response.Fail(w, response.NewAPIError(response.CodeValidation,
				"TOTP is not allowed by MFA policy", nil))
			return
		}
	}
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
	return challenge, r.completion().AllowEnrollment(challenge)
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
		if r.sessionIss == nil {
			response.Fail(w, response.NewAPIError(response.CodeStateUnavailable, "session issuance is not configured", nil))
			return
		}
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
		ctx := domain.WithTenant(req.Context(), ticket.TenantID())
		r.failComplete(w, r.completion().ConfirmEnrollment(ctx, w, req, ticket, challenge, in.MFAToken, code))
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
	r.failComplete(w, r.completion().ConfirmSession(ctx, w, req, subject.TenantID, subject.UserID,
		sess.AuthContext(), code, map[string]any{"confirmed": true}))
}

package handler

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// reissuedSession is the domain result of upgrading or confirming an existing
// Login Session; HTTP handlers serialize the cookie and JSON response.
type reissuedSession struct {
	Issued    sessionissue.Issued
	Assurance string
}

// mfaComplete 是 MFA 完成的唯一状态机（无 HTTP 依赖）。
//
// 它拥有「权威 reload → 当前策略 Decide → 固化验证事实 → 登录审计 → 交付 → 作废事务」
// 的顺序，也拥有受限事务的准入门槛。step-up 重签走独立的 ReissueSession：
// 只 Decide → 轮换会话，绝不 MarkVerified/Clear，也不能清掉正在进行的登录事务。
type mfaComplete struct {
	factors    MFAVerifier
	challenges mfachallenge.Store
	issuer     *sessionissue.Issuer
	issuerURL  string
	now        func() time.Time
	// completion 是与其它认证入口共享的唯一 authcompletion.Module。
	completion *authcompletion.Module
}

func newMFAComplete(completion *authcompletion.Module, factors MFAVerifier, challenges mfachallenge.Store,
	issuer *sessionissue.Issuer, issuerURL string) *mfaComplete {
	return &mfaComplete{
		completion: completion, factors: factors, challenges: challenges,
		issuer: issuer, issuerURL: issuerURL,
		now: func() time.Time { return time.Now().UTC() },
	}
}

// Evidence 为一次事务取得本次认证证据与是否足以交付的判定。
// 已验证事务只返回已固化的证据，绝不重新消费 TOTP 时间步或恢复码。
// 验证码错误返回原始 ErrInvalidCode，由调用方交给 Retry 重签事务。
func (c *mfaComplete) Evidence(ctx context.Context, challenge mfachallenge.Challenge, code string) (authn.Context, authn.Decision, error) {
	if challenge.Verified {
		return challenge.AuthContext(), authn.Decision{State: authn.StateCompleted}, nil
	}
	method, err := c.factors.VerifyFactor(ctx, challenge.TenantID, challenge.UserID, code)
	switch {
	case errors.Is(err, mfa.ErrInvalidCode):
		return authn.Context{}, authn.Decision{}, err
	case errors.Is(err, mfa.ErrNotEnrolled):
		// 受限绑定必须沿用原事务已验证的账号事实（租户、用户、密码证据）。
		return challenge.AuthContext(), authn.Decision{State: authn.StateNeedsEnrollment}, nil
	case err != nil:
		return authn.Context{}, authn.Decision{}, mfaError(err)
	}
	subject := challenge.AuthContext().Verified(method, c.now(), false)
	if method == authn.MethodRecoveryCode {
		return subject, authn.Decision{State: authn.StateNeedsRecovery}, nil
	}
	return subject, authn.Decision{State: authn.StateCompleted}, nil
}

// AllowEnrollment 是受限事务的唯一准入门槛：只有受限事务可以绑定认证器。
func (c *mfaComplete) AllowEnrollment(challenge mfachallenge.Challenge) error {
	if !challenge.Restricted() {
		return response.NewAPIError(response.CodeForbidden,
			"this transaction does not allow enrollment", nil)
	}
	return nil
}

// ValidateOriginal rejects stale evidence before a factor is consumed.
func (c *mfaComplete) ValidateOriginal(ctx context.Context, subject authn.Context) error {
	return c.completion.AuthorizeOriginal(ctx, subject)
}

func (c *mfaComplete) RequireEnrollment(ctx context.Context, subject authn.Context, binding *authtxnBinding) error {
	return c.completion.RequireEnrollment(ctx, subject, binding)
}

// Complete 按当前策略判定、落持久登录审计并交付登录结果。
// 原证据代际在交付前再次确认；只有交付成功才 Clear 事务。
func (c *mfaComplete) Complete(ctx context.Context, ticket sessionTicket, challenge mfachallenge.Challenge,
	token string, subject authn.Context, secure bool) (loginDelivery, error) {
	return c.finish(ctx, ticket, challenge, token, subject, false, secure)
}

func (c *mfaComplete) finish(ctx context.Context, ticket sessionTicket, challenge mfachallenge.Challenge,
	token string, subject authn.Context, confirmed, secure bool) (loginDelivery, error) {
	var completed authcompletion.Result
	var err error
	if confirmed {
		completed, err = c.completion.AfterConfirmation(ctx, subject, challenge.Binding)
	} else {
		completed, err = c.completion.Finish(ctx, subject, challenge.Binding)
	}
	if err != nil {
		return loginDelivery{}, err
	}
	subject = completed.Context
	// 先固化「已完成验证」：审计或签发失败时同一事务的重试只做交付，不重复消费因子。
	verified := challenge
	verified.Methods = subject.Methods
	verified.AuthTime = subject.AuthTime
	verified.UserVerified = subject.UserVerified
	verified.CredentialVersion = subject.CredentialVersion
	if err := c.challenges.MarkVerified(ctx, token, verified); err != nil {
		return loginDelivery{}, err
	}
	if err := c.completion.AuditLogin(ctx, subject); err != nil {
		return loginDelivery{}, err
	}
	delivery, err := deliverLogin(ctx, c.issuer, ticket.TenantID(), subject,
		challenge.Binding, c.issuerURL, secure)
	if err != nil {
		return loginDelivery{}, err
	}
	// 凭据已交付：作废事务，使验证事实不能继续重放。
	_ = c.challenges.Clear(ctx, token)
	return delivery, nil
}

// ConfirmEnrollment 确认待确认认证器并完成受限事务。
// 确认先于权威 reload：新的凭据代际必须进入本次签发证据。
func (c *mfaComplete) ConfirmEnrollment(ctx context.Context, ticket sessionTicket, challenge mfachallenge.Challenge,
	token, code string, secure bool) (loginDelivery, error) {
	if err := c.AllowEnrollment(challenge); err != nil {
		return loginDelivery{}, err
	}
	// 上一轮确认已成功固化但审计/签发失败而重试时，直接走交付，不重复消费 TOTP 时间步。
	if challenge.Verified {
		return c.finish(ctx, ticket, challenge, token, challenge.AuthContext(), true, secure)
	}
	// 确认也会消费因子输入：原证据与组织因子策略必须在确认前有效。
	if err := c.ValidateOriginal(ctx, challenge.AuthContext()); err != nil {
		return loginDelivery{}, err
	}
	if err := c.completion.CheckFactorAllowed(ctx, challenge.TenantID, challenge.UserID, domain.OrgMFAFactorTOTP); err != nil {
		return loginDelivery{}, err
	}
	if err := c.factors.Confirm(ctx, challenge.TenantID, challenge.UserID, code); err != nil {
		if errors.Is(err, mfa.ErrInvalidCode) {
			return loginDelivery{}, c.Retry(ctx, challenge, err)
		}
		return loginDelivery{}, mfaError(err)
	}
	// 确认成功后代际变化是本次完成内部拥有的唯一显式转换。
	subject := challenge.AuthContext().
		Without(authn.MethodRecoveryCode).
		Verified(authn.MethodTOTP, c.now(), false)
	return c.finish(ctx, ticket, challenge, token, subject, true, secure)
}

// Retry 在验证码错误时重签带已用次数的新 token，并返回附带重试凭据的错误；
// 达到上限返回 invalidMFAChallenge 要求重新输密码。
func (c *mfaComplete) Retry(ctx context.Context, challenge mfachallenge.Challenge, cause error) error {
	limit := challenge.AttemptsLimit()
	if challenge.Attempts+1 >= limit {
		return invalidMFAChallenge()
	}
	retry := challenge
	retry.Attempts = challenge.Attempts + 1
	retry.Verified = false
	issued, err := c.challenges.Reissue(ctx, retry)
	if err != nil {
		return err
	}
	fail := mfaError(cause)
	if apiErr, ok := fail.(*response.APIError); ok {
		apiErr.Details = map[string]any{
			"mfa_token":     issued.Token,
			"attempts_left": issued.AttemptsLeft,
		}
	}
	return fail
}

// ReissueStepUp 是既有会话补充认证的唯一入口：验证成功后仅重签会话。
// 恢复码不能升级会话，只能进入受限恢复重新绑定。
func (c *mfaComplete) ReissueStepUp(ctx context.Context, base *sso.Session,
	code string, secure bool) (reissuedSession, error) {
	original, err := baseAuthContext(base)
	if err != nil {
		return reissuedSession{}, err
	}
	if err := c.ValidateOriginal(ctx, original); err != nil {
		return reissuedSession{}, err
	}
	method, err := c.factors.VerifyFactor(ctx, base.TenantID, base.UserID, code)
	if err != nil {
		return reissuedSession{}, mfaError(err)
	}
	return c.ReissueSession(ctx, base, original.Verified(method, c.now(), false), false, secure)
}

// ConfirmSession 确认会话路径的待确认认证器，再用新代际重签会话。
//
// 已有 active TOTP 时，替换认证器必须在确认前校验当前 active TOTP 动态码
// （currentCode），不能仅凭一个普通 SSO 会话撤销旧认证器与恢复码。
// 首次绑定没有 active TOTP，不需要 currentCode；受限首登/恢复走
// ConfirmEnrollment，不经过这里。
func (c *mfaComplete) ConfirmSession(ctx context.Context, base *sso.Session,
	currentCode, code string, secure bool) (reissuedSession, error) {
	original, err := baseAuthContext(base)
	if err != nil {
		return reissuedSession{}, err
	}
	if err := c.ValidateOriginal(ctx, original); err != nil {
		return reissuedSession{}, err
	}
	if err := c.completion.CheckFactorAllowed(ctx, base.TenantID, base.UserID, domain.OrgMFAFactorTOTP); err != nil {
		return reissuedSession{}, err
	}
	if err := c.verifyCurrentFactorForRebind(ctx, base.TenantID, base.UserID, currentCode); err != nil {
		return reissuedSession{}, err
	}
	if err := c.factors.Confirm(ctx, base.TenantID, base.UserID, code); err != nil {
		return reissuedSession{}, mfaError(err)
	}
	return c.ReissueSession(ctx, base, original.Verified(authn.MethodTOTP, c.now(), false), true, secure)
}

func baseAuthContext(base *sso.Session) (authn.Context, error) {
	if base == nil || (base.ID == "" && base.Handle == "") || base.TenantID == "" || base.UserID == "" {
		return authn.Context{}, response.NewAPIError(response.CodeUnauthorized, "SSO session required", nil)
	}
	return base.AuthContext(), nil
}

// verifyCurrentFactorForRebind 在替换已有 active TOTP 之前校验当前因子。
// 没有 active TOTP 时是首次绑定，无需旧因子；状态不可读时 fail-closed。
func (c *mfaComplete) verifyCurrentFactorForRebind(ctx context.Context, tenantID, userID, currentCode string) error {
	status, err := c.factors.Status(ctx, tenantID, userID)
	if err != nil {
		return mfaError(err)
	}
	if !status.Enabled {
		return nil
	}
	currentCode = strings.TrimSpace(currentCode)
	if currentCode == "" {
		return response.NewAPIError(response.CodeValidation,
			"current_code is required to replace an existing authenticator", nil)
	}
	if err := c.factors.VerifyTOTPOnly(ctx, tenantID, userID, currentCode); err != nil {
		return mfaError(err)
	}
	return nil
}

// ReissueSession 用新的认证事实轮换既有会话：签发新会话后回收原会话，
// 避免旧 Cookie 继续有效或占用并发会话配额（R14）。
// 它只做 Decide → Issue/Rotate：不做 MarkVerified/Clear，也不触碰登录事务。
// transition 只由 ConfirmSession 传入，表示已确认认证器带来的显式代际转换；
// 代际递增后顺带清理该用户其它旧代际记录（这些会话本就已被代际门禁拒绝）。
func (c *mfaComplete) ReissueSession(ctx context.Context, base *sso.Session,
	upgraded authn.Context, transition, secure bool) (reissuedSession, error) {
	if _, err := baseAuthContext(base); err != nil {
		return reissuedSession{}, err
	}
	if upgraded.TenantID != base.TenantID || upgraded.UserID != base.UserID {
		return reissuedSession{}, response.NewAPIError(response.CodeForbidden,
			"authentication context does not match current session", nil)
	}
	var completed authcompletion.Result
	var err error
	if transition {
		completed, err = c.completion.AfterConfirmation(ctx, upgraded, nil)
	} else {
		completed, err = c.completion.Finish(ctx, upgraded, nil)
	}
	if err != nil {
		return reissuedSession{}, err
	}
	upgraded = completed.Context
	ticket, err := c.issuer.Admit(ctx, base.TenantID)
	if err != nil {
		return reissuedSession{}, err
	}
	issued, err := c.issuer.Rotate(ctx, ticket, base, upgraded, secure)
	if err != nil {
		return reissuedSession{}, err
	}
	if transition {
		c.issuer.PruneStaleSessions(ctx, base.TenantID, base.UserID, upgraded.CredentialVersion)
	}
	return reissuedSession{Issued: issued, Assurance: completed.Decision.Assurance}, nil
}

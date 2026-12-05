package handler

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/pending"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// mfaAuth 是完成路径读取权威账号状态与当前策略的最小接口。
type mfaAuth interface {
	UserByID(ctx context.Context, id string) (*domain.User, error)
	Decide(ctx context.Context, subject authn.Context, userMFARequired bool) (authn.Decision, error)
}

// mfaConfirmer 确认待确认认证器；确认会递增凭据代际。
type mfaConfirmer interface {
	Confirm(ctx context.Context, tenantID, userID, code string) error
}

// mfaComplete 是 MFA 完成的唯一状态机。
//
// 它拥有「权威 reload → 当前策略 Decide → 固化验证事实 → 交付 → 作废事务」
// 的顺序，也拥有受限事务的准入门槛。step-up 重签走独立的 ReissueSession：
// 只 Decide → Issue，绝不 MarkVerified/Clear，也不能清掉正在进行的登录事务。
type mfaComplete struct {
	auth       mfaAuth
	factors    MFAVerifier
	challenges mfachallenge.Store
	issuer     *sessionissue.Issuer
	surface    *httpsurface.Surface
	issuerURL  string
	now        func() time.Time
	// completion 拥有原始证据有效性、代际裁定与显式转换；调用方不再覆盖代际。
	completion authn.Completion
}

func newMFAComplete(auth mfaAuth, factors MFAVerifier, challenges mfachallenge.Store,
	issuer *sessionissue.Issuer, surface *httpsurface.Surface, issuerURL string) *mfaComplete {
	return &mfaComplete{
		auth: auth, factors: factors, challenges: challenges,
		issuer: issuer, surface: surface, issuerURL: issuerURL,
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

// loadAccount 从权威账号读取当前状态；读不到时 fail-closed，而不是把旧证据升级。
func (c *mfaComplete) loadAccount(ctx context.Context, userID string) (*domain.User, authn.AccountState, error) {
	user, err := c.auth.UserByID(ctx, userID)
	if err != nil {
		return nil, authn.AccountState{}, err
	}
	if user == nil {
		return nil, authn.AccountState{}, invalidMFAChallenge()
	}
	return user, authn.AccountState{
		CredentialVersion: user.CredentialVersion,
		Active:            user.CanAuthenticate(),
	}, nil
}

// ValidateOriginal 在因子使用之前校验证据记录的原始代际仍有效。
// 密码重置、全局下线、账号不可用或证据代际不匹配都在这里被拒绝。
func (c *mfaComplete) ValidateOriginal(ctx context.Context, subject authn.Context) error {
	_, state, err := c.loadAccount(ctx, subject.UserID)
	if err != nil {
		return err
	}
	if err := c.completion.AuthorizeOriginal(subject, state); err != nil {
		return invalidMFAChallenge()
	}
	return nil
}

// Complete 按当前策略判定并交付登录结果。
// 原证据代际在交付前再次确认；只有交付成功才 Clear 事务。
func (c *mfaComplete) Complete(ctx context.Context, w http.ResponseWriter, req *http.Request,
	ticket sessionTicket, challenge mfachallenge.Challenge, token string, subject authn.Context) error {
	user, state, err := c.loadAccount(ctx, subject.UserID)
	if err != nil {
		return err
	}
	return c.completeWithUser(ctx, w, req, ticket, challenge, token, subject, user, state, false)
}

func (c *mfaComplete) completeWithUser(ctx context.Context, w http.ResponseWriter, req *http.Request,
	ticket sessionTicket, challenge mfachallenge.Challenge, token string, subject authn.Context,
	user *domain.User, state authn.AccountState, transition bool) error {
	subject, err := c.completion.Completed(subject, state, transition)
	if err != nil {
		return invalidMFAChallenge()
	}
	decision, err := c.auth.Decide(ctx, subject, user.MFARequired)
	if err != nil {
		return err
	}
	if !decision.Complete() {
		// 事务期间策略或因子状态变化：不得签发完整凭据，回到受限状态。
		response.Fail(w, pending.Begin(ctx, c.challenges, subject, challenge.Binding, decision))
		return nil
	}
	// 先固化「已完成验证」：签发失败时同一事务的重试只做签发，不重复消费因子。
	verified := challenge
	verified.Methods = subject.Methods
	verified.AuthTime = subject.AuthTime
	verified.UserVerified = subject.UserVerified
	verified.CredentialVersion = subject.CredentialVersion
	if err := c.challenges.MarkVerified(ctx, token, verified); err != nil {
		return err
	}
	delivery, err := deliverLogin(withRequestDevice(ctx, req), c.issuer, ticket.TenantID(), subject,
		challenge.Binding, c.issuerURL, c.surface.CookieSecure(req))
	if err != nil {
		return err
	}
	// 凭据已交付：作废事务，使验证事实不能继续重放。
	_ = c.challenges.Clear(ctx, token)
	writeLoginDelivery(w, delivery, map[string]any{"verified": true})
	return nil
}

// ConfirmEnrollment 确认待确认认证器并完成受限事务。
// 确认先于权威 reload：新的凭据代际必须进入本次签发证据。
func (c *mfaComplete) ConfirmEnrollment(ctx context.Context, w http.ResponseWriter, req *http.Request,
	ticket sessionTicket, challenge mfachallenge.Challenge, token, code string) error {
	if err := c.AllowEnrollment(challenge); err != nil {
		return err
	}
	// 确认也会消费因子输入：原证据必须在确认前有效。
	if err := c.ValidateOriginal(ctx, challenge.AuthContext()); err != nil {
		return err
	}
	confirmer, ok := c.factors.(mfaConfirmer)
	if !ok {
		return response.NewAPIError(response.CodeStateUnavailable, "MFA confirmation is unavailable", nil)
	}
	if err := confirmer.Confirm(ctx, challenge.TenantID, challenge.UserID, code); err != nil {
		if errors.Is(err, mfa.ErrInvalidCode) {
			return c.Retry(ctx, w, challenge, err)
		}
		return mfaError(err)
	}
	// 确认成功后代际变化是本次完成内部拥有的唯一显式转换。
	user, state, err := c.loadAccount(ctx, challenge.UserID)
	if err != nil {
		return err
	}
	subject := challenge.AuthContext().
		Without(authn.MethodRecoveryCode).
		Verified(authn.MethodTOTP, c.now(), false)
	return c.completeWithUser(ctx, w, req, ticket, challenge, token, subject, user, state, true)
}

// Retry 在验证码错误时重签带已用次数的新 token；达到上限必须重新输密码。
//
// 上限取自事务载荷（AttemptsLimit），与 Reissue 内部判定同源：旧令牌没有
// 载荷快照时两边都回落到默认策略，因此这里的预检不会与 Reissue 冲突。
func (c *mfaComplete) Retry(ctx context.Context, w http.ResponseWriter, challenge mfachallenge.Challenge, cause error) error {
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
	response.Fail(w, fail)
	return nil
}

// ReissueStepUp 是既有会话补充认证的唯一入口：验证成功后仅重签会话。
// 恢复码不能升级会话，只能进入受限恢复重新绑定。
func (c *mfaComplete) ReissueStepUp(ctx context.Context, w http.ResponseWriter, req *http.Request,
	tenantID, userID string, base authn.Context, code string, extra map[string]any) error {
	if err := c.ValidateOriginal(ctx, base); err != nil {
		return err
	}
	method, err := c.factors.VerifyFactor(ctx, tenantID, userID, code)
	if err != nil {
		return mfaError(err)
	}
	if method == authn.MethodRecoveryCode {
		response.Fail(w, pending.Begin(ctx, c.challenges,
			base.Verified(method, c.now(), false), nil,
			authn.Decision{State: authn.StateNeedsRecovery}))
		return nil
	}
	return c.ReissueSession(ctx, w, req, tenantID, userID,
		base.Verified(method, c.now(), false), extra, false)
}

// ConfirmSession 确认会话路径的待确认认证器，再用新代际重签会话。
func (c *mfaComplete) ConfirmSession(ctx context.Context, w http.ResponseWriter, req *http.Request,
	tenantID, userID string, base authn.Context, code string, extra map[string]any) error {
	if err := c.ValidateOriginal(ctx, base); err != nil {
		return err
	}
	confirmer, ok := c.factors.(mfaConfirmer)
	if !ok {
		return response.NewAPIError(response.CodeStateUnavailable, "MFA confirmation is unavailable", nil)
	}
	if err := confirmer.Confirm(ctx, tenantID, userID, code); err != nil {
		return mfaError(err)
	}
	return c.ReissueSession(ctx, w, req, tenantID, userID,
		base.Verified(authn.MethodTOTP, c.now(), false), extra, true)
}

// ReissueSession 用新的认证事实重签既有会话。
// 它只做 Decide → Issue：不做 MarkVerified/Clear，也不触碰登录事务。
// transition 只由 ConfirmSession 传入，表示已确认认证器带来的显式代际转换。
func (c *mfaComplete) ReissueSession(ctx context.Context, w http.ResponseWriter, req *http.Request,
	tenantID, userID string, upgraded authn.Context, extra map[string]any, transition bool) error {
	user, state, err := c.loadAccount(ctx, userID)
	if err != nil {
		return err
	}
	upgraded, err = c.completion.Completed(upgraded, state, transition)
	if err != nil {
		return invalidMFAChallenge()
	}
	decision, err := c.auth.Decide(ctx, upgraded, user.MFARequired)
	if err != nil {
		return err
	}
	ticket, err := c.issuer.Admit(req.Context(), tenantID)
	if err != nil {
		return err
	}
	issued, err := c.issuer.Issue(withRequestDevice(ctx, req), ticket, upgraded, c.surface.CookieSecure(req))
	if err != nil {
		return err
	}
	issued.Write(w)
	data := map[string]any{"assurance": decision.Assurance, "expires_at": issued.Session.ExpiresAt}
	for k, v := range extra {
		data[k] = v
	}
	response.OK(w, data)
	return nil
}

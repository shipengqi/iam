// Package selfservice 拥有已登录用户在既有 Login Session 上的全部自助凭据与认证器变更：
// TOTP 注册/确认/step-up、状态与关闭、恢复码重生成、Passkey 注册/删除与自助改密。
//
// 所有高敏写路径统一在单一模块内执行：权威加载账号与策略（绝不硬编码 userMFARequired=false、
// 策略拒绝在消费 TOTP 时间步之前发生）、按用户步进限流、近期认证校验、同事务 uow 落库与
// 持久审计事件，以及经 sessionissue.Issuer.Renew 轮换当前会话（作废旧口令、不改写 last_login_at）。
package selfservice

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	waweb "github.com/iam-platform/iam/apps/auth-service/internal/webauthn"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/domain/recentauth"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
	"github.com/iam-platform/iam/packages/go/platform/passwordhistory"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
)

// RecentAuthWindow 是 C2 认证器操作窗口；联邦绑定使用 C4 的独立命名窗口。
const RecentAuthWindow = recentauth.AuthenticatorWindow

// PolicyEvaluator 按当前租户/组织策略与账号 MFA 要求判定认证上下文。
type PolicyEvaluator interface {
	Decide(ctx context.Context, subject authn.Context, userMFARequired bool) (authn.Decision, error)
}

// UserStore 读取权威账号并执行带历史的密码更新。
type UserStore interface {
	GetByID(ctx context.Context, id string) (*domain.User, error)
	UpdatePasswordWithHistory(ctx context.Context, tenantID, userID, previousHash, newHash string, historyCount int) error
}

// MFAManager 是 TOTP 生命周期的编译期依赖（零运行时 downcast）。
type MFAManager interface {
	Enroll(ctx context.Context, tenantID, userID, accountName string) (*mfa.Enrollment, error)
	Confirm(ctx context.Context, tenantID, userID, code string) error
	VerifyFactor(ctx context.Context, tenantID, userID, code string) (string, error)
	Status(ctx context.Context, tenantID, userID string) (mfa.Status, error)
	VerifyTOTPOnly(ctx context.Context, tenantID, userID, code string) error
	DisableSelfService(ctx context.Context, tenantID, userID string, clearRequirement bool) (int64, error)
	RegenerateRecoveryCodes(ctx context.Context, tenantID, userID string) ([]string, error)
}

// PasskeyManager 是 Passkey 注册、列表与删除的编译期依赖。
type PasskeyManager interface {
	ListCredentials(ctx context.Context, tenantID, userID string) ([]waweb.CredentialInfo, error)
	DeleteCredential(ctx context.Context, tenantID, userID string, credentialID []byte) (int64, error)
	BeginRegistration(ctx context.Context, tenantID, userID string) (any, string, error)
	FinishRegistration(ctx context.Context, tenantID, userID, sessionID string, response json.RawMessage) (int64, error)
}

// IdentityPresence 查询账号是否持有至少一个有效的外部联邦绑定（用于「不移除最后一种登录方式」门禁）。
type IdentityPresence interface {
	HasActiveIdentity(ctx context.Context, tenantID, userID string) (bool, error)
}

// LockoutClearer 在自助改密后清理账号与标识符锁定状态（最佳努力，不回滚已提交改密）。
type LockoutClearer interface {
	Clear(ctx context.Context, key string) error
}

// MFAStatus 是面向调用方的权威 TOTP 状态视图。
type MFAStatus struct {
	TOTPEnabled            bool `json:"totp_enabled"`
	TOTPPending            bool `json:"totp_pending"`
	RecoveryCodesRemaining int  `json:"recovery_codes_remaining"`
	MFARequired            bool `json:"mfa_required"`
}

// Deps 是自助凭据模块的完整依赖面；必需 seam 缺失在构造期 fail-fast。
type Deps struct {
	Admission       tenantadmission.TenantAdmission
	Policy          PolicyEvaluator
	Users           UserStore
	PasswordHistory *passwordhistory.Service
	LeakChecker     domain.PasswordLeakChecker
	MFA             MFAManager
	Passkeys        PasskeyManager
	Identities      IdentityPresence
	Transactions    Transactions
	Sessions        sso.Store
	SessionIss      *sessionissue.Issuer
	Limiter         *ratelimit.Limiter
	Completion      *authcompletion.Module
	Lockouts        LockoutClearer
	Brands          tenantbranding.Reader
	Renderer        mail.Renderer
	Now             func() time.Time
}

// Module 拥有已登录用户的全部自助凭据与认证器生命周期规则。
type Module struct {
	admission       tenantadmission.TenantAdmission
	policy          PolicyEvaluator
	users           UserStore
	passwordHistory *passwordhistory.Service
	leakChecker     domain.PasswordLeakChecker
	mfa             MFAManager
	passkeys        PasskeyManager
	identities      IdentityPresence
	tx              Transactions
	sessions        sso.Store
	sessionIss      *sessionissue.Issuer
	limiter         *ratelimit.Limiter
	completion      *authcompletion.Module
	lockouts        LockoutClearer
	brands          tenantbranding.Reader
	renderer        mail.Renderer
	now             func() time.Time
}

// New 构造自助凭据模块；关键依赖缺失在启动期暴露，不退化为请求期 503。
func New(deps Deps) *Module {
	if deps.Admission == nil || deps.Policy == nil || deps.Users == nil ||
		deps.PasswordHistory == nil || deps.MFA == nil || deps.Transactions == nil ||
		deps.Sessions == nil || deps.SessionIss == nil || deps.Limiter == nil || deps.Completion == nil {
		panic("selfservice: missing required dependency")
	}
	nowFn := deps.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	identities := deps.Identities
	if identities == nil {
		identities = NoIdentities{}
	}
	return &Module{
		admission:       deps.Admission,
		policy:          deps.Policy,
		users:           deps.Users,
		passwordHistory: deps.PasswordHistory,
		leakChecker:     deps.LeakChecker,
		mfa:             deps.MFA,
		passkeys:        deps.Passkeys,
		identities:      identities,
		tx:              deps.Transactions,
		sessions:        deps.Sessions,
		sessionIss:      deps.SessionIss,
		limiter:         deps.Limiter,
		completion:      deps.Completion,
		lockouts:        deps.Lockouts,
		brands:          deps.Brands,
		renderer:        deps.Renderer,
		now:             nowFn,
	}
}

// MFAStatus 返回权威 TOTP 状态与当前真实 MFA 要求（含 User.MFARequired 与租户/组织策略）；
// 任意权威状态不可读时 fail-closed 返回 503。
func (m *Module) MFAStatus(ctx context.Context, session *sso.Session) (MFAStatus, error) {
	if err := requireSession(session); err != nil {
		return MFAStatus{}, err
	}
	tenantCtx := domain.WithTenant(ctx, session.TenantID)
	user, err := m.loadActiveUser(tenantCtx, session.UserID)
	if err != nil {
		return MFAStatus{}, err
	}
	st, err := m.mfa.Status(tenantCtx, session.TenantID, session.UserID)
	if err != nil {
		return MFAStatus{}, mfaError(err)
	}
	// 用仅密码上下文查询「策略+用户自选是否要求 MFA」，避免已通过 MFA 的会话被误判为 false。
	decision, err := m.policy.Decide(tenantCtx, passwordOnlyContext(session), user.MFARequired)
	if err != nil {
		return MFAStatus{}, err
	}
	return MFAStatus{
		TOTPEnabled:            st.Enabled,
		TOTPPending:            st.Pending,
		RecoveryCodesRemaining: st.RecoveryCodesRemaining,
		MFARequired:            needsMFA(decision),
	}, nil
}

// DisableTOTP 在确认当前策略允许后校验 TOTP 动态码，同事务撤销 TOTP 并记录持久审计，
// 最后轮换当前会话（去掉已失效的 TOTP 证据、作废旧会话口令、不改写 last_login_at）。
func (m *Module) DisableTOTP(ctx context.Context, session *sso.Session, code string, secure bool) (sessionissue.Completion, error) {
	if err := requireSession(session); err != nil {
		return sessionissue.Completion{}, err
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return sessionissue.Completion{}, response.NewAPIError(response.CodeValidation, "code is required", nil)
	}
	if err := m.checkBudget(ctx, session.TenantID, session.UserID); err != nil {
		return sessionissue.Completion{}, err
	}
	tenantCtx := domain.WithTenant(ctx, session.TenantID)
	ticket, err := m.sessionIss.Admit(tenantCtx, session.TenantID)
	if err != nil {
		return sessionissue.Completion{}, err
	}
	if _, err := m.loadActiveUser(tenantCtx, session.UserID); err != nil {
		return sessionissue.Completion{}, err
	}
	// 先检查身份域/租户/组织最低策略，再消费 TOTP 时间步：策略拒绝 409 不应浪费用户的动态码。
	minDecision, err := m.policy.Decide(tenantCtx, passwordOnlyContext(session), false)
	if err != nil {
		return sessionissue.Completion{}, err
	}
	minRequiresMFA := needsMFA(minDecision)
	if minRequiresMFA && !hasOtherFactor(minDecision.Available, authn.FactorTOTP) {
		return sessionissue.Completion{}, response.NewAPIError(response.CodeConflict,
			"MFA is required by policy; enroll another factor before disabling TOTP", nil)
	}
	if err := m.mfa.VerifyTOTPOnly(tenantCtx, session.TenantID, session.UserID, code); err != nil {
		return sessionissue.Completion{}, mfaError(err)
	}
	// 租户/组织策略不强制 MFA 时，用户显式关闭最后一个认证器应同事务清除自选 mfa_required（ADR-0009）。
	clearRequirement := !minRequiresMFA
	var newVersion int64
	err = m.tx.Run(tenantCtx, Mutation{
		TenantID: session.TenantID,
		UserID:   session.UserID,
		Action:   "account.mfa_disabled",
		Resource: "authenticator",
		Details: map[string]any{
			"kind":              "totp",
			"source":            "self_service",
			"clear_requirement": clearRequirement,
		},
	}, func(txctx context.Context) error {
		var disableErr error
		newVersion, disableErr = m.mfa.DisableSelfService(txctx, session.TenantID, session.UserID, clearRequirement)
		return mfaError(disableErr)
	})
	if err != nil {
		return sessionissue.Completion{}, err
	}
	next := session.AuthContext().Without(authn.MethodTOTP).Without(authn.MethodRecoveryCode)
	next.CredentialVersion = newVersion
	return m.sessionIss.Renew(tenantCtx, ticket, session, next, secure)
}

// RegenerateRecoveryCodes 校验当前 TOTP 动态码，同事务撤销旧恢复码批次、签发新批次并落持久审计。
func (m *Module) RegenerateRecoveryCodes(ctx context.Context, session *sso.Session, code string) ([]string, error) {
	if err := requireSession(session); err != nil {
		return nil, err
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return nil, response.NewAPIError(response.CodeValidation, "code is required", nil)
	}
	if err := m.checkBudget(ctx, session.TenantID, session.UserID); err != nil {
		return nil, err
	}
	tenantCtx := domain.WithTenant(ctx, session.TenantID)
	if _, err := m.loadActiveUser(tenantCtx, session.UserID); err != nil {
		return nil, err
	}
	if err := m.mfa.VerifyTOTPOnly(tenantCtx, session.TenantID, session.UserID, code); err != nil {
		return nil, mfaError(err)
	}
	var codes []string
	err := m.tx.Run(tenantCtx, Mutation{
		TenantID: session.TenantID,
		UserID:   session.UserID,
		Action:   "account.mfa_recovery_codes_regenerated",
		Resource: "authenticator",
		Details:  map[string]any{"kind": "totp", "source": "self_service"},
	}, func(txctx context.Context) error {
		var regenErr error
		codes, regenErr = m.mfa.RegenerateRecoveryCodes(txctx, session.TenantID, session.UserID)
		return mfaError(regenErr)
	})
	if err != nil {
		return nil, err
	}
	return codes, nil
}

// ChangePassword 校验当前口令与新口令策略/泄露/历史，同事务提交新哈希、凭据代际递增、
// 持久审计与邮件通知事件，随后轮换当前浏览器会话并最佳努力清理其它旧代际会话与锁定。
func (m *Module) ChangePassword(ctx context.Context, session *sso.Session, currentPassword, newPassword string, secure bool) (sessionissue.Completion, error) {
	if err := requireSession(session); err != nil {
		return sessionissue.Completion{}, err
	}
	if currentPassword == "" || newPassword == "" {
		return sessionissue.Completion{}, response.NewAPIError(response.CodeValidation,
			"current_password and new_password are required", nil)
	}
	if err := m.checkBudget(ctx, session.TenantID, session.UserID); err != nil {
		return sessionissue.Completion{}, err
	}
	tenantCtx := domain.WithTenant(ctx, session.TenantID)
	adm, err := m.admission.Admit(tenantCtx, session.TenantID)
	if err != nil {
		return sessionissue.Completion{}, err
	}
	ticket, err := m.sessionIss.Admit(tenantCtx, session.TenantID)
	if err != nil {
		return sessionissue.Completion{}, err
	}
	user, err := m.loadActiveUser(tenantCtx, session.UserID)
	if err != nil {
		return sessionissue.Completion{}, err
	}
	if strings.TrimSpace(user.PasswordHash) == "" {
		return sessionissue.Completion{}, response.NewAPIError(response.CodeUnauthorized,
			"current password is not set or account is inactive", nil)
	}
	if !passwordhash.Default().Verify(user.PasswordHash, currentPassword) {
		return sessionissue.Completion{}, response.NewAPIError(response.CodeUnauthorized,
			"current password is incorrect", nil)
	}
	policy := adm.Config().Password
	if err := usecase.ValidatePasswordWithChecker(tenantCtx, newPassword, policy, m.leakChecker); err != nil {
		return sessionissue.Completion{}, err
	}
	if err := m.passwordHistory.RejectReuse(tenantCtx, session.TenantID, user.ID, user.PasswordHash, newPassword, policy.MaxHistory()); err != nil {
		return sessionissue.Completion{}, err
	}
	// 昂贵的哈希与邮件渲染在拿数据库锁之前完成。
	newHash, err := passwordhash.Default().Hash(newPassword)
	if err != nil {
		return sessionissue.Completion{}, response.NewAPIError(response.CodeStateUnavailable, "hash password failed", nil)
	}
	var noteEvent *mq.Event
	if user.Email != "" {
		if ev, evErr := m.passwordChangedNotification(tenantCtx, session.TenantID, user); evErr == nil && ev != nil {
			noteEvent = ev
		} else if evErr != nil {
			slog.Warn("selfservice: prepare password changed notification failed",
				"tenant", session.TenantID, "user", user.ID, "error", evErr)
		}
	}
	var newVersion int64
	err = m.tx.Run(tenantCtx, Mutation{
		TenantID:     session.TenantID,
		UserID:       user.ID,
		Action:       "account.password_changed",
		Resource:     "account",
		Details:      map[string]any{"source": "self_service"},
		Notification: noteEvent,
	}, func(txctx context.Context) error {
		if err := m.users.UpdatePasswordWithHistory(txctx, session.TenantID, user.ID, user.PasswordHash, newHash, policy.MaxHistory()); err != nil {
			return response.NewAPIError(response.CodeStateUnavailable, "update password failed", nil)
		}
		updated, reloadErr := m.users.GetByID(txctx, user.ID)
		if reloadErr == nil && updated != nil && updated.CredentialVersion > user.CredentialVersion {
			newVersion = updated.CredentialVersion
		} else {
			newVersion = user.CredentialVersion + 1
		}
		return nil
	})
	if err != nil {
		return sessionissue.Completion{}, err
	}
	next := session.AuthContext()
	next.CredentialVersion = newVersion
	done, err := m.sessionIss.Renew(tenantCtx, ticket, session, next, secure)
	if err != nil {
		return sessionissue.Completion{}, err
	}
	// 清理其它旧代际会话与锁定是提交后的最佳努力：权威代际递增已即时作废旧凭据（ADR-0005）。
	m.pruneStaleSessions(tenantCtx, session.TenantID, user.ID, newVersion)
	m.clearLockouts(tenantCtx, session.TenantID, user)
	return done, nil
}

// BeginPasskeyRegistration 在用户级步进预算与近期认证校验通过后生成注册仪式。
// 仪式会话由 manager 绑定到当前可信主体（tenantID/userID）；后续 finish 必须由
// 同一主体的会话完成，避免跨账号 ceremony 被借用。
func (m *Module) BeginPasskeyRegistration(ctx context.Context, session *sso.Session) (any, string, error) {
	if err := requireSession(session); err != nil {
		return nil, "", err
	}
	if m.passkeys == nil {
		return nil, "", response.NewAPIError(response.CodeStateUnavailable, "webauthn is unavailable", nil)
	}
	if err := m.checkBudget(ctx, session.TenantID, session.UserID); err != nil {
		return nil, "", err
	}
	if err := m.RequireRecentAuth(session.AuthContext()); err != nil {
		return nil, "", err
	}
	tenantCtx := domain.WithTenant(ctx, session.TenantID)
	if err := m.completion.AuthorizeOriginal(tenantCtx, session.AuthContext()); err != nil {
		return nil, "", err
	}
	if err := m.completion.CheckFactorAllowed(tenantCtx, session.TenantID, session.UserID, domain.OrgMFAFactorWebAuthn); err != nil {
		return nil, "", err
	}
	options, ceremonyID, err := m.passkeys.BeginRegistration(tenantCtx, session.TenantID, session.UserID)
	if err != nil {
		return nil, "", passkeyError(err)
	}
	return options, ceremonyID, nil
}

// FinishPasskeyRegistration 在步进预算与近期认证复核通过后，同事务提交凭据写入、
// 代际递增与持久审计，随后轮换当前会话。审计失败会回滚凭据写入，不能留下无审计
// 的认证器变更。
func (m *Module) FinishPasskeyRegistration(ctx context.Context, session *sso.Session, sessionID string, credential json.RawMessage, secure bool) (sessionissue.Completion, error) {
	if err := requireSession(session); err != nil {
		return sessionissue.Completion{}, err
	}
	if strings.TrimSpace(sessionID) == "" || len(credential) == 0 {
		return sessionissue.Completion{}, response.NewAPIError(response.CodeValidation,
			"session_id and credential are required", nil)
	}
	if m.passkeys == nil {
		return sessionissue.Completion{}, response.NewAPIError(response.CodeStateUnavailable, "webauthn is unavailable", nil)
	}
	if err := m.checkBudget(ctx, session.TenantID, session.UserID); err != nil {
		return sessionissue.Completion{}, err
	}
	if err := m.RequireRecentAuth(session.AuthContext()); err != nil {
		return sessionissue.Completion{}, err
	}
	tenantCtx := domain.WithTenant(ctx, session.TenantID)
	if err := m.completion.AuthorizeOriginal(tenantCtx, session.AuthContext()); err != nil {
		return sessionissue.Completion{}, err
	}
	if err := m.completion.CheckFactorAllowed(tenantCtx, session.TenantID, session.UserID, domain.OrgMFAFactorWebAuthn); err != nil {
		return sessionissue.Completion{}, err
	}
	ticket, err := m.sessionIss.Admit(tenantCtx, session.TenantID)
	if err != nil {
		return sessionissue.Completion{}, err
	}
	var newVersion int64
	err = m.tx.Run(tenantCtx, Mutation{
		TenantID: session.TenantID,
		UserID:   session.UserID,
		Action:   "webauthn.credential_registered",
		Resource: "authenticator",
		Details:  map[string]any{"kind": "webauthn", "source": "self_service"},
	}, func(txctx context.Context) error {
		var regErr error
		newVersion, regErr = m.passkeys.FinishRegistration(txctx, session.TenantID, session.UserID, sessionID, credential)
		return passkeyError(regErr)
	})
	if err != nil {
		return sessionissue.Completion{}, err
	}
	next := session.AuthContext()
	next.CredentialVersion = newVersion
	return m.sessionIss.Renew(tenantCtx, ticket, session, next, secure)
}

// DeletePasskey 在步进限流、近期认证、强制 MFA（含 User.MFARequired）与最后可用登录方式校验通过后，
// 同事务删除 Passkey、递增凭据代际并写入持久审计，随后轮换当前会话。
func (m *Module) DeletePasskey(ctx context.Context, session *sso.Session, credentialID []byte, secure bool) (sessionissue.Completion, error) {
	if err := requireSession(session); err != nil {
		return sessionissue.Completion{}, err
	}
	if len(credentialID) == 0 {
		return sessionissue.Completion{}, response.NewAPIError(response.CodeValidation, "invalid credential id", nil)
	}
	if m.passkeys == nil {
		return sessionissue.Completion{}, response.NewAPIError(response.CodeStateUnavailable, "webauthn is unavailable", nil)
	}
	if err := m.checkBudget(ctx, session.TenantID, session.UserID); err != nil {
		return sessionissue.Completion{}, err
	}
	if err := m.RequireRecentAuth(session.AuthContext()); err != nil {
		return sessionissue.Completion{}, err
	}
	tenantCtx := domain.WithTenant(ctx, session.TenantID)
	ticket, err := m.sessionIss.Admit(tenantCtx, session.TenantID)
	if err != nil {
		return sessionissue.Completion{}, err
	}
	user, err := m.loadActiveUser(tenantCtx, session.UserID)
	if err != nil {
		return sessionissue.Completion{}, err
	}
	creds, err := m.passkeys.ListCredentials(tenantCtx, session.TenantID, session.UserID)
	if err != nil {
		return sessionissue.Completion{}, passkeyError(err)
	}
	targetID := base64.RawURLEncoding.EncodeToString(credentialID)
	found := false
	for _, c := range creds {
		if c.CredentialID == targetID {
			found = true
			break
		}
	}
	if !found {
		return sessionissue.Completion{}, response.NewAPIError(response.CodeNotFound, "credential not found", nil)
	}
	otherPasskeys := len(creds) - 1
	// ADR-0009：删除单个认证器不得绕过强制 MFA 或自动关闭 User.MFARequired。
	decision, err := m.policy.Decide(tenantCtx, passwordOnlyContext(session), user.MFARequired)
	if err != nil {
		return sessionissue.Completion{}, err
	}
	if needsMFA(decision) && otherPasskeys == 0 && !hasOtherFactor(decision.Available, authn.FactorWebAuthn) {
		return sessionissue.Completion{}, response.NewAPIError(response.CodeConflict,
			"MFA is required; enroll another factor before deleting the last Passkey", nil)
	}
	// ADR-0009：不得移除账号的最后一种可用登录方式。
	if otherPasskeys == 0 && strings.TrimSpace(user.PasswordHash) == "" {
		hasFed, fedErr := m.identities.HasActiveIdentity(tenantCtx, session.TenantID, session.UserID)
		if fedErr != nil {
			return sessionissue.Completion{}, response.NewAPIError(response.CodeStateUnavailable,
				"identity state temporarily unavailable", nil)
		}
		if !hasFed {
			return sessionissue.Completion{}, response.NewAPIError(response.CodeConflict,
				"cannot remove the last available login method", nil)
		}
	}
	var newVersion int64
	err = m.tx.Run(tenantCtx, Mutation{
		TenantID: session.TenantID,
		UserID:   session.UserID,
		Action:   "webauthn.credential_deleted",
		Resource: "authenticator",
		Details:  map[string]any{"kind": "webauthn", "source": "self_service"},
	}, func(txctx context.Context) error {
		var delErr error
		newVersion, delErr = m.passkeys.DeleteCredential(txctx, session.TenantID, session.UserID, credentialID)
		return passkeyError(delErr)
	})
	if err != nil {
		return sessionissue.Completion{}, err
	}
	next := session.AuthContext()
	if otherPasskeys == 0 && next.Has(authn.MethodPassword) {
		next = next.Without(authn.MethodWebAuthn)
		next.UserVerified = false
	}
	next.CredentialVersion = newVersion
	return m.sessionIss.Renew(tenantCtx, ticket, session, next, secure)
}

func requireSession(session *sso.Session) error {
	if session == nil || session.ID == "" || session.TenantID == "" || session.UserID == "" {
		return response.NewAPIError(response.CodeUnauthorized, "SSO session required", nil)
	}
	return nil
}

func (m *Module) loadActiveUser(ctx context.Context, userID string) (*domain.User, error) {
	user, err := m.users.GetByID(ctx, userID)
	if err != nil {
		if errors.Is(err, usecase.ErrUserNotFound) {
			return nil, response.NewAPIError(response.CodeUnauthorized, "invalid credentials", nil)
		}
		return nil, response.NewAPIError(response.CodeStateUnavailable, "account store unavailable", nil)
	}
	if user == nil || !user.CanAuthenticate() {
		return nil, response.NewAPIError(response.CodeUnauthorized, "account is inactive", nil)
	}
	return user, nil
}

// RequireRecentAuth 是会话类高敏操作的统一近期真实认证门禁：
// 凭据代际、已验证方法、认证时间窗口与时钟偏移都在这一处。
func RequireRecentAuth(c authn.Context, now time.Time) error {
	if err := recentauth.RequireRecent(recentauth.Evidence{
		CredentialVersion: c.CredentialVersion, Methods: c.Methods, AuthTime: c.AuthTime,
	}, now, recentauth.AuthenticatorWindow); err != nil {
		return response.NewAPIError(response.CodeUnauthorized,
			"recent authentication is required", map[string]any{"reauthentication_required": true})
	}
	return nil
}

// RequireRecentAuth 在模块内复用同一门禁与注入时钟。
func (m *Module) RequireRecentAuth(c authn.Context) error {
	return RequireRecentAuth(c, m.now())
}

func passwordOnlyContext(session *sso.Session) authn.Context {
	return authn.NewContext(session.TenantID, session.UserID, session.CredentialVersion, session.AuthTime, authn.MethodPassword)
}

func needsMFA(d authn.Decision) bool {
	return d.State == authn.StateNeedsFactor || d.State == authn.StateNeedsEnrollment
}

func hasOtherFactor(factors []string, excluding string) bool {
	for _, f := range factors {
		if !strings.EqualFold(strings.TrimSpace(f), excluding) && strings.TrimSpace(f) != "" {
			return true
		}
	}
	return false
}

func (m *Module) pruneStaleSessions(ctx context.Context, tenantID, userID string, currentVersion int64) {
	// 专用旧代际清理能力：不能用 ListByUser，版本化存储的展示列表会过滤掉
	// 旧代际会话，导致这些会话无法被枚举删除并继续占用并发会话配额。
	if _, err := m.sessions.PruneStaleSessions(ctx, tenantID, userID, currentVersion); err != nil {
		slog.Warn("selfservice: prune stale sessions failed", "tenant", tenantID, "user", userID, "error", err)
	}
}

func (m *Module) clearLockouts(ctx context.Context, tenantID string, user *domain.User) {
	if m.lockouts == nil || user == nil || tenantID == "" {
		return
	}
	keys := []string{lockout.UserKey(tenantID, user.ID)}
	for _, id := range []string{user.Email, user.Phone, user.Username} {
		if id = strings.TrimSpace(id); id != "" {
			keys = append(keys, lockout.IdentifierKey(tenantID, id))
		}
	}
	for _, key := range keys {
		if err := m.lockouts.Clear(ctx, key); err != nil {
			slog.Warn("selfservice: clear lockout failed", "tenant", tenantID, "user", user.ID, "error", err)
		}
	}
}

func (m *Module) passwordChangedNotification(ctx context.Context, tenantID string, user *domain.User) (*mq.Event, error) {
	if m.brands == nil || m.renderer == nil || user == nil || strings.TrimSpace(user.Email) == "" {
		return nil, nil
	}
	brand, err := m.brands.Published(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	subject, body, err := m.renderer.Render(mail.RenderSpec{
		Kind: mail.KindPasswordChanged, Language: languageFor(user, brand.Locale), Brand: brand.Brand,
	})
	if err != nil {
		return nil, err
	}
	note := notify.Notification{
		ID: newID("ntf"), TenantID: tenantID, Channel: "email", To: user.Email,
		Subject: subject, Template: string(mail.KindPasswordChanged),
		Data: map[string]string{"body": body, "template": string(mail.KindPasswordChanged)},
	}
	payload, err := json.Marshal(note)
	if err != nil {
		return nil, err
	}
	ev, err := mq.NewEvent(mq.EventSpec{
		ID: newID("evt"), Type: mq.EventNotification, TenantID: tenantID, Payload: payload, Durable: true,
	})
	if err != nil {
		return nil, err
	}
	return &ev, nil
}

func languageFor(user *domain.User, tenantLocales []string) string {
	if user != nil {
		for _, raw := range []string{user.PreferredLanguage, user.Locale} {
			if lang := mail.NormalizeLanguage(raw); lang != "" {
				return lang
			}
		}
	}
	for _, raw := range tenantLocales {
		if lang := mail.NormalizeLanguage(raw); lang != "" {
			return lang
		}
	}
	return "zh"
}

func newID(prefix string) string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}

func mfaError(err error) error {
	if err == nil {
		return nil
	}
	var api *response.APIError
	if errors.As(err, &api) {
		return api
	}
	switch {
	case errors.Is(err, mfa.ErrInvalidCode):
		return response.NewAPIError(response.CodeValidation, "invalid verification code", nil)
	case errors.Is(err, mfa.ErrNotEnrolled):
		return response.NewAPIError(response.CodeMFANotEnrolled, "no usable authenticator for this account", nil)
	default:
		return response.NewAPIError(response.CodeStateUnavailable, "authenticator state temporarily unavailable", nil)
	}
}

func passkeyError(err error) error {
	if err == nil {
		return nil
	}
	var api *response.APIError
	if errors.As(err, &api) {
		return api
	}
	switch {
	case errors.Is(err, waweb.ErrNotFound):
		return response.NewAPIError(response.CodeNotFound, "credential not found", nil)
	case errors.Is(err, waweb.ErrUserDisabled):
		return response.NewAPIError(response.CodeForbidden, "account is disabled", nil)
	case errors.Is(err, waweb.ErrSessionInvalid):
		return response.NewAPIError(response.CodeValidation, "WebAuthn ceremony session invalid or expired", nil)
	case errors.Is(err, waweb.ErrCredentialExists):
		return response.NewAPIError(response.CodeConflict, "credential already registered", nil)
	default:
		var protoErr *protocol.Error
		if errors.As(err, &protoErr) {
			return response.NewAPIError(response.CodeValidation, "WebAuthn assertion or attestation failed", nil)
		}
		return response.NewAPIError(response.CodeStateUnavailable, "webauthn temporarily unavailable", nil)
	}
}

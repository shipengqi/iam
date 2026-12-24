package accountrecovery

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/loginrisk"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/pagelinks"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
	"github.com/iam-platform/iam/packages/go/platform/passwordhistory"
	"github.com/iam-platform/iam/packages/go/platform/passwordleak"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
)

// UserReader / UserWriter 只取恢复流程需要的能力，便于测试桩实现。
type UserReader interface {
	GetByID(ctx context.Context, id string) (*domain.User, error)
	GetByEmail(ctx context.Context, email string) (*domain.User, error)
	GetByPhone(ctx context.Context, phone string) (*domain.User, error)
	GetByUsername(ctx context.Context, username string) (*domain.User, error)
}

type UserWriter interface {
	UpdatePasswordHash(ctx context.Context, tenantID, userID, passwordHash string) error
	// UpdatePasswordWithHistory 同事务写入新哈希、归档旧哈希并递增一次凭据代际。
	UpdatePasswordWithHistory(ctx context.Context, tenantID, userID, previousHash, newHash string, historyCount int) error
	UpdateEmailVerified(ctx context.Context, tenantID, userID, email string) error
}

// Publisher 是异步通知的交付 seam；生产由 outbox.Writer 支撑。
type Publisher interface {
	Publish(ctx context.Context, topic string, event mq.Event) error
}

// mailerPublisher 把通知事件直接交给同步邮件适配器。它是 Publisher 的一个
// adapter，而不是运行时的 nil 降级：装配层可以明确选择 MQ 或同步发信。
type mailerPublisher struct{ mailer mail.Mailer }

func (p mailerPublisher) Publish(ctx context.Context, _ string, event mq.Event) error {
	var note notify.Notification
	if err := json.Unmarshal(event.Payload, &note); err != nil {
		return err
	}
	return p.mailer.Send(ctx, mail.Message{
		To: []string{note.To}, Subject: note.Subject, Body: note.Data["body"],
	})
}

// CaptchaGate 是找回流程的验证码 seam。调用方交出入口名与已准入租户上下文，
// 实现负责算策略、把记录 kind 与策略对账、按记录分派并单次消费；
// 请求体字段不参与种类决策。nil 属装配错误。
type CaptchaGate interface {
	Require(ctx context.Context, adm *tenantadmission.Admission, kinds []captcha.Kind, in captcha.Input) error
}

// LockoutClearer 清除密码重置/改密后的账号与标识符锁定状态（最佳努力，不回滚已提交改密）。
type LockoutClearer interface {
	Clear(ctx context.Context, key string) error
}

// Service 编排账号恢复：发信、验证、重置、撤销。
// 恢复完成提交密码、历史、代际和审计；会话清理与通知是提交后的独立效果。
type Service struct {
	users           UserReader
	writer          UserWriter
	store           Store
	throttle        Throttle
	captchas        CaptchaGate
	mailer          mail.Mailer
	admission       tenantadmission.TenantAdmission
	completion      Completion
	sessions        sso.Store
	lockouts        LockoutClearer
	publisher       Publisher
	auditor         *notify.Auditor
	renderer        mail.Renderer
	brands          tenantbranding.Reader
	leakChecker     domain.PasswordLeakChecker
	passwordHistory *passwordhistory.Service
	pagesURL        string // 托管页面根地址，用于拼链接
	resetPath       string
	verifyPath      string
	verifyTTL       time.Duration
	minWait         time.Duration
}

// Deps is the complete interface of the account recovery module. Every seam
// the service reads is supplied in one literal; a missing one fails at
// construction instead of silently disabling an endpoint or a notification.
type Deps struct {
	Users           UserReader
	Writer          UserWriter
	Store           Store
	Throttle        Throttle
	Captchas        CaptchaGate
	Mailer          mail.Mailer
	Admission       tenantadmission.TenantAdmission
	Completion      Completion
	Sessions        sso.Store
	Lockouts        LockoutClearer
	PagesURL        string
	Publisher       Publisher
	Auditor         *notify.Auditor
	Renderer        mail.Renderer
	Brands          tenantbranding.Reader
	LeakChecker     domain.PasswordLeakChecker
	PasswordHistory *passwordhistory.Service
	MinWait         time.Duration
}

// NewService constructs the whole module in one call. Publisher selects the
// delivery topology: MQ publisher in production, synchronous mailer adapter
// in tests/dev. An absent publisher selects the explicit mailer adapter; an
// absent mailer is an explicit DiscardMailer (never retaining content or a nil
// that fails at request time).
func NewService(deps Deps) *Service {
	if deps.Users == nil || deps.Writer == nil || deps.Store == nil || deps.Throttle == nil ||
		deps.Captchas == nil || deps.Admission == nil || deps.Completion == nil || deps.Sessions == nil ||
		deps.Auditor == nil || deps.Renderer == nil || deps.Brands == nil ||
		strings.TrimSpace(deps.PagesURL) == "" {
		panic("accountrecovery: incomplete service dependencies")
	}
	mailer := deps.Mailer
	if mailer == nil {
		mailer = mail.DiscardMailer{}
	}
	publisher := deps.Publisher
	if publisher == nil {
		publisher = mailerPublisher{mailer: mailer}
	}
	leakChecker := deps.LeakChecker
	if leakChecker == nil {
		leakChecker = passwordleak.Offline()
	}
	passwordHistory := deps.PasswordHistory
	if passwordHistory == nil {
		passwordHistory = passwordhistory.New(passwordhistory.NewMemoryStore())
	}
	minWait := deps.MinWait
	if minWait <= 0 {
		minWait = 150 * time.Millisecond
	}
	return &Service{
		users: deps.Users, writer: deps.Writer, store: deps.Store, throttle: deps.Throttle,
		captchas: deps.Captchas, mailer: mailer,
		admission: tenantadmission.MustAdmission(deps.Admission), completion: deps.Completion, sessions: deps.Sessions,
		lockouts: deps.Lockouts, publisher: publisher, auditor: deps.Auditor,
		renderer: deps.Renderer, brands: deps.Brands, leakChecker: leakChecker,
		passwordHistory: passwordHistory,
		pagesURL:        strings.TrimRight(deps.PagesURL, "/"), resetPath: "/reset-password", verifyPath: "/verify-email",
		verifyTTL: VerifyTTL, minWait: minWait,
	}
}

// checkCaptcha 守护所有高风险入口：要不要挑战、要哪种由 captcha.Required
// 唯一决定；高风险入口两种都关闭时兜底图像（fail-closed）。
// adm 是整个进程唯一的已准入租户事实，调用方不解释任何开关。
func (s *Service) checkCaptcha(ctx context.Context, adm *tenantadmission.Admission,
	entry captcha.Entry, in captcha.Input) error {
	if adm == nil {
		return response.NewAPIError(response.CodeStateUnavailable, "captcha gate not configured", nil)
	}
	return s.captchas.Require(ctx, adm,
		captcha.Required(entry, adm.Config(), loginrisk.Verdict{}), in)
}

// uniform 抹平「账号存在与否」路径的耗时差异，防止时序枚举。
func (s *Service) uniform(ctx context.Context, fn func() error) error {
	start := time.Now()
	err := fn()
	if d := s.minWait - time.Since(start); d > 0 {
		select {
		case <-time.After(d):
		case <-ctx.Done():
		}
	}
	return err
}

// ResetRequest 是找回请求的最小输入；验证码答案由前端原样透传，模式由服务端配置决定。
type ResetRequest struct {
	Identifier string
	Captcha    captcha.Input
}

type ResendRequest struct {
	Identifier string
	Captcha    captcha.Input
}

// RequestReset 请求重置链接。账号存在与否、是否有恢复渠道都走同一骨架并返回相同结果；
// 租户准入、限流、验证码与权威存储故障才上抛错误，它们与账号状态无关。
//
// 恢复资格以「已验证邮箱」为准（users.email_verified_at）。未验证邮箱只写 decoy 令牌，
// 公开响应与耗时保持一致。
func (s *Service) RequestReset(ctx context.Context, req ResetRequest) error {
	return s.uniform(ctx, func() error {
		id := normalizeIdentifier(req.Identifier)
		if id == "" {
			return response.NewAPIError(response.CodeValidation, "identifier is required", nil)
		}
		tenantID, _ := domain.TenantIDFromContext(ctx)

		// 租户级准入必须前置且原样上抛（400/403/503 描述的是调用方租户，不泄露账号是否存在）。
		adm, err := s.admission.Admit(ctx, tenantID)
		if err != nil {
			return err
		}
		// 验证码先于恢复限流：要求验证码或答错不应消耗「找回」额度，
		// 否则首提必然浪费一次、答错一次即 429。验证码签发/校验端点自带限流。
		// 模式只取租户权威配置，答案错误与账号状态无关。
		if err := s.checkCaptcha(ctx, adm, captcha.EntryPasswordReset, req.Captcha); err != nil {
			return err
		}
		if err := s.throttleRequest(ctx, tenantID, id); err != nil {
			return err
		}

		user, err := s.resolveUser(ctx, strings.TrimSpace(req.Identifier))
		if err != nil && !errors.Is(err, usecase.ErrUserNotFound) {
			return response.NewAPIError(response.CodeStateUnavailable, "account store unavailable", nil)
		}
		if !eligible(user, emailVerified) {
			// 所有不可达账号走同一条令牌写入路径；decoy 不发布，公开响应仍是恒定成功。
			if err := s.issueDecoy(ctx, tenantID, PurposePasswordReset, id); err != nil {
				return err
			}
			s.record(ctx, tenantID, "", "account.recovery_no_channel", "failure", map[string]any{
				"purpose": string(PurposePasswordReset), "channel": "email", "reason": "no_verified_email",
			})
			return nil
		}

		// 令牌有效期按租户策略生效；配置缺字段时回落 DefaultTTL。
		// 只影响新签发的令牌：已签发的仍按原 TTL 过期。
		ttl := time.Duration(adm.Config().Password.ResetTokenTTLMinutes) * time.Minute
		if ttl <= 0 {
			ttl = DefaultTTL
		}
		token, err := s.issueToken(ctx, tenantID, PurposePasswordReset, user.ID, ttl)
		if err != nil {
			return err
		}
		link, err := s.link(s.resetPath, tenantID, token)
		if err != nil {
			return err
		}
		s.record(ctx, tenantID, user.ID, "account.recovery_requested", "accepted", map[string]any{
			"purpose": string(PurposePasswordReset), "channel": "email",
		})
		s.deliverAndRecord(ctx, tenantID, user, mail.KindPasswordReset, map[string]string{
			"link": link, "minutes": strconv.Itoa(int(ttl.Minutes())),
		}, "account.recovery_delivery")
		return nil
	})
}

// RequestVerification 为新注册/补验证流程发放邮箱验证链接；统一响应防枚举。
// 这是模块内部入口，不重复计入 identifier/租户限流；公开重发入口见 ResendVerification。
func (s *Service) RequestVerification(ctx context.Context, tenantID, userID, email string) error {
	if tenantID == "" || userID == "" || email == "" {
		return nil
	}
	return s.uniform(ctx, func() error {
		user, err := s.users.GetByID(ctx, userID)
		if err != nil && !errors.Is(err, usecase.ErrUserNotFound) {
			return response.NewAPIError(response.CodeStateUnavailable, "account store unavailable", nil)
		}
		if user == nil || user.Email != email {
			if err := s.issueDecoy(ctx, tenantID, PurposeEmailVerify, email); err != nil {
				return err
			}
			s.record(ctx, tenantID, "", "account.verification_no_channel", "failure", map[string]any{
				"purpose": string(PurposeEmailVerify), "channel": "email", "reason": "user_mismatch",
			})
			return nil
		}
		return s.issueVerification(ctx, tenantID, user)
	})
}

// ResendVerification 按 identifier 重发验证邮件；响应恒定，防枚举。
func (s *Service) ResendVerification(ctx context.Context, req ResendRequest) error {
	return s.uniform(ctx, func() error {
		id := normalizeIdentifier(req.Identifier)
		if id == "" {
			return response.NewAPIError(response.CodeValidation, "identifier is required", nil)
		}
		tenantID, _ := domain.TenantIDFromContext(ctx)
		adm, err := s.admission.Admit(ctx, tenantID)
		if err != nil {
			return err
		}
		if err := s.checkCaptcha(ctx, adm, captcha.EntryResendVerification, req.Captcha); err != nil {
			return err
		}
		if err := s.throttleRequest(ctx, tenantID, id); err != nil {
			return err
		}
		user, err := s.resolveUser(ctx, strings.TrimSpace(req.Identifier))
		if err != nil && !errors.Is(err, usecase.ErrUserNotFound) {
			return response.NewAPIError(response.CodeStateUnavailable, "account store unavailable", nil)
		}
		if !eligible(user, emailUnverified) {
			if err := s.issueDecoy(ctx, tenantID, PurposeEmailVerify, id); err != nil {
				return err
			}
			s.record(ctx, tenantID, "", "account.verification_no_channel", "failure", map[string]any{
				"purpose": string(PurposeEmailVerify), "channel": "email", "reason": "no_unverified_email",
			})
			return nil
		}
		return s.issueVerification(ctx, tenantID, user)
	})
}

// issueVerification 是验证邮件的唯一签发路径，不做耗时兜底以保证调用方只兜一次。
func (s *Service) issueVerification(ctx context.Context, tenantID string, user *domain.User) error {
	token, err := s.issueToken(ctx, tenantID, PurposeEmailVerify, encodeEmailVerifySubject(user.ID, user.Email), s.verifyTTL)
	if err != nil {
		return err
	}
	link, err := s.link(s.verifyPath, tenantID, token)
	if err != nil {
		return err
	}
	s.record(ctx, tenantID, user.ID, "account.verification_requested", "accepted", map[string]any{
		"purpose": string(PurposeEmailVerify), "channel": "email",
	})
	s.deliverAndRecord(ctx, tenantID, user, mail.KindEmailVerify, map[string]string{
		"link": link, "minutes": strconv.Itoa(int(s.verifyTTL.Minutes())),
	}, "account.verification_sent")
	return nil
}

// VerifyEmail 原子消费邮箱验证令牌；密码恢复的单次变更由 Completion 提交。
func (s *Service) VerifyEmail(ctx context.Context, token string) error {
	token = strings.TrimSpace(token)
	if token == "" {
		return response.NewAPIError(response.CodeValidation, "token and password are required", nil)
	}
	tenantID, _ := domain.TenantIDFromContext(ctx)
	if _, err := s.admission.Admit(ctx, tenantID); err != nil {
		return err
	}
	rawSubject, err := s.store.Take(ctx, tenantID, PurposeEmailVerify, HashToken(token))
	if err != nil {
		return recoveryError(err)
	}
	userID, boundEmail := decodeEmailVerifySubject(rawSubject)
	user, err := s.users.GetByID(ctx, userID)
	if err != nil {
		return recoveryError(resetAccountError(err))
	}
	if !eligible(user, emailIgnored) {
		return recoveryError(ErrInvalidToken)
	}
	// 令牌必须绑定签发时的目标邮箱：用户改绑邮箱后，发给旧邮箱的链接不得验证新邮箱。
	if boundEmail != "" && !strings.EqualFold(strings.TrimSpace(user.Email), boundEmail) {
		return recoveryError(ErrInvalidToken)
	}
	if err := s.writer.UpdateEmailVerified(ctx, tenantID, user.ID, user.Email); err != nil {
		return err
	}
	s.record(ctx, tenantID, user.ID, "account.email_verified", "success", map[string]any{"purpose": string(PurposeEmailVerify), "channel": "email"})
	return nil
}

// Reset 确认恢复完成：原恢复权保留至到期/被新链接替代，回执保证同次
// 重试不再改密。密码、历史、代际和审计同事务；Redis 清理不再递增代际。
func (s *Service) Reset(ctx context.Context, token, newPassword string) error {
	token = strings.TrimSpace(token)
	if token == "" || newPassword == "" {
		return response.NewAPIError(response.CodeValidation, "token and password are required", nil)
	}
	tenantID, _ := domain.TenantIDFromContext(ctx)
	adm, err := s.admission.Admit(ctx, tenantID)
	if err != nil {
		return err
	}
	tokenHash := HashToken(token)
	userID, err := s.store.Inspect(ctx, tenantID, PurposePasswordReset, tokenHash)
	if err != nil {
		return recoveryError(err)
	}
	policy := adm.Config().Password
	// Expensive preparation happens before taking database locks. Its errors are
	// applied only to new operations; a committed replay does not reapply them.
	prepareErr := usecase.ValidatePasswordWithChecker(ctx, newPassword, policy, s.leakChecker)
	var hash string
	if prepareErr == nil {
		var prepared string
		prepared, prepareErr = passwordhash.Default().Hash(newPassword)
		hash = prepared
	}
	outcome, err := s.completion.Complete(ctx, ResetChange{
		UserID: userID, TokenHash: tokenHash, Password: newPassword,
		NewHash: hash, HistoryCount: policy.MaxHistory(),
		Notification: func(txctx context.Context, user *domain.User) (mq.Event, error) {
			return s.notificationEvent(txctx, tenantID, user, mail.KindPasswordChanged, nil)
		},
		Validate: func(txctx context.Context, user *domain.User) error {
			current, err := s.store.Inspect(txctx, tenantID, PurposePasswordReset, tokenHash)
			if err != nil {
				return err
			}
			if current != user.ID {
				return ErrInvalidToken
			}
			if prepareErr != nil {
				return prepareErr
			}
			return s.passwordHistory.RejectReuse(txctx, tenantID, user.ID, user.PasswordHash, newPassword, policy.MaxHistory())
		},
	})
	if err != nil {
		return recoveryError(err)
	}
	// Repeating cleanup is safe: it only deletes immutable sessions from older
	// generations. It must not mark the user or delete a fresh login after reset.
	s.cleanupResetSessions(ctx, tenantID, outcome.User)
	// 重置密码成功后清除账号与各登录标识符的暴力破解锁定，避免用户重置后仍被锁住无法登录。
	s.clearLockout(ctx, tenantID, outcome.User)
	if !outcome.Replayed {
		deliveryErr := outcome.NotificationError
		if outcome.Notification != nil {
			deliveryErr = s.publisher.Publish(ctx, "notification", *outcome.Notification)
		}
		deliveryOutcome := "success"
		if outcome.NotificationQueued {
			deliveryOutcome = "accepted"
		}
		if deliveryErr != nil {
			deliveryOutcome = "failure"
			slog.Warn("recovery notification failed", "tenant", tenantID, "user", outcome.User.ID, "error", deliveryErr)
		}
		s.record(ctx, tenantID, outcome.User.ID, "account.password_changed_delivery", deliveryOutcome, map[string]any{"purpose": string(mail.KindPasswordChanged), "channel": "email"})
	}
	return nil
}

func recoveryError(err error) error {
	if errors.Is(err, ErrInvalidToken) {
		return response.NewAPIError(response.CodeValidation, "invalid or expired reset token", nil)
	}
	var api *response.APIError
	if errors.As(err, &api) {
		return err
	}
	return response.NewAPIError(response.CodeStateUnavailable, "recovery completion temporarily unavailable", nil)
}

// ChangePassword 用户自助改密：校验当前口令、新口令策略/泄露/历史，同事务写入新哈希并递增
// credential_version，清理旧代际会话与账号锁定，记录审计并发送改密通知。
func (s *Service) ChangePassword(ctx context.Context, tenantID, userID, currentPassword, newPassword string) (*domain.User, error) {
	if tenantID == "" || userID == "" {
		return nil, response.NewAPIError(response.CodeUnauthorized, "authentication required", nil)
	}
	if currentPassword == "" || newPassword == "" {
		return nil, response.NewAPIError(response.CodeValidation, "current_password and new_password are required", nil)
	}
	adm, err := s.admission.Admit(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	tenantCtx := domain.WithTenant(ctx, tenantID)
	user, err := s.users.GetByID(tenantCtx, userID)
	if err != nil {
		if errors.Is(err, usecase.ErrUserNotFound) {
			return nil, response.NewAPIError(response.CodeUnauthorized, "invalid credentials", nil)
		}
		return nil, response.NewAPIError(response.CodeStateUnavailable, "account store unavailable", nil)
	}
	if !eligible(user, emailIgnored) || strings.TrimSpace(user.PasswordHash) == "" {
		return nil, response.NewAPIError(response.CodeUnauthorized, "current password is not set or account is inactive", nil)
	}
	if !passwordhash.Default().Verify(user.PasswordHash, currentPassword) {
		return nil, response.NewAPIError(response.CodeUnauthorized, "current password is incorrect", nil)
	}
	policy := adm.Config().Password
	if err := usecase.ValidatePasswordWithChecker(tenantCtx, newPassword, policy, s.leakChecker); err != nil {
		return nil, err
	}
	if err := s.passwordHistory.RejectReuse(tenantCtx, tenantID, user.ID, user.PasswordHash, newPassword, policy.MaxHistory()); err != nil {
		return nil, err
	}
	newHash, err := passwordhash.Default().Hash(newPassword)
	if err != nil {
		return nil, response.NewAPIError(response.CodeStateUnavailable, "hash password failed", nil)
	}
	if err := s.writer.UpdatePasswordWithHistory(tenantCtx, tenantID, user.ID, user.PasswordHash, newHash, policy.MaxHistory()); err != nil {
		return nil, response.NewAPIError(response.CodeStateUnavailable, "update password failed", nil)
	}
	updated, reloadErr := s.users.GetByID(tenantCtx, userID)
	if reloadErr == nil && updated != nil {
		user = updated
	} else {
		user.PasswordHash = newHash
		user.CredentialVersion++
	}
	s.cleanupResetSessions(tenantCtx, tenantID, user)
	s.clearLockout(tenantCtx, tenantID, user)
	s.record(tenantCtx, tenantID, user.ID, "account.password_changed", "success", map[string]any{"source": "self_service"})
	if user.Email != "" {
		if ev, evErr := s.notificationEvent(tenantCtx, tenantID, user, mail.KindPasswordChanged, nil); evErr == nil {
			if pubErr := s.publisher.Publish(tenantCtx, "notification", ev); pubErr != nil {
				slog.Warn("self-service password change notification failed", "tenant", tenantID, "user", user.ID, "error", pubErr)
			}
		}
	}
	return user, nil
}

func (s *Service) clearLockout(ctx context.Context, tenantID string, user *domain.User) {
	if s.lockouts == nil || user == nil || tenantID == "" {
		return
	}
	keys := []string{lockout.UserKey(tenantID, user.ID)}
	for _, id := range []string{user.Email, user.Phone, user.Username} {
		if id = strings.TrimSpace(id); id != "" {
			keys = append(keys, lockout.IdentifierKey(tenantID, id))
		}
	}
	for _, key := range keys {
		if err := s.lockouts.Clear(ctx, key); err != nil {
			slog.Warn("recovery lockout clear failed", "tenant", tenantID, "user", user.ID, "error", err)
		}
	}
}

func (s *Service) cleanupResetSessions(ctx context.Context, tenantID string, user *domain.User) {
	sessions, err := s.sessions.ListByUser(ctx, tenantID, user.ID)
	if err != nil {
		slog.Warn("recovery session cleanup failed", "tenant", tenantID, "user", user.ID, "error", err)
		return
	}
	for _, session := range sessions {
		if session.CredentialVersion >= user.CredentialVersion {
			continue
		}
		// 列表只给出公开句柄：清理按句柄删除，永远不需要（也拿不到）会话口令。
		if err := s.sessions.DeleteByHandle(ctx, tenantID, session.Handle); err != nil {
			slog.Warn("recovery session cleanup failed", "tenant", tenantID, "user", user.ID, "error", err)
		}
	}
}

// issueToken 持久化令牌摘要。令牌存储故障是权威状态故障，必须 fail-closed 上抛；
// 公开响应和真实审计因此在存储故障时保持一致。
func (s *Service) issueToken(ctx context.Context, tenantID string, p Purpose, userID string, ttl time.Duration) (string, error) {
	token, err := newToken()
	if err != nil {
		return "", response.NewAPIError(response.CodeStateUnavailable, "generate token failed", nil)
	}
	if err := s.store.Issue(ctx, tenantID, p, HashToken(token), userID, ttl); err != nil {
		return "", response.NewAPIError(response.CodeStateUnavailable, "credential store temporarily unavailable", nil)
	}
	return token, nil
}

// issueDecoy 为不可达账号写入短 TTL 令牌，使令牌存储路径与真实账号一致。
// 明文只存在于进程内并返回即丢弃，任何渠道都收不到它。
func (s *Service) issueDecoy(ctx context.Context, tenantID string, p Purpose, identifier string) error {
	_, err := s.issueToken(ctx, tenantID, p, decoyUserID(tenantID, identifier), DecoyTTL)
	return err
}

// link 只委托共享契约，不在此处重写域名或查询参数规则。
func (s *Service) link(path, tenantID, token string) (string, error) {
	link, err := pagelinks.Resolve(s.pagesURL, path, tenantID, token)
	if err != nil {
		return "", response.NewAPIError(response.CodeStateUnavailable, "page link configuration invalid", nil)
	}
	return link, nil
}

// deliverAndRecord 把投递结果落成独立审计事实：请求受理与通知成功是两件事，
// 投递失败只记失败，不给客户端返回账号相关的差异。
func (s *Service) deliverAndRecord(ctx context.Context, tenantID string, user *domain.User,
	kind mail.Kind, values map[string]string, action string) {
	err := s.deliver(ctx, tenantID, user, kind, values)
	outcome := "success"
	if err != nil {
		outcome = "failure"
		slog.Warn("account recovery delivery failed", "tenant", tenantID, "purpose", kind, "error", err)
	}
	s.record(ctx, tenantID, user.ID, action, outcome, map[string]any{
		"purpose": string(kind), "channel": "email",
	})
}

// deliver 先渲染再投递；渲染错误原样上抛，绝不把失败包装成发送成功。
func (s *Service) deliver(ctx context.Context, tenantID string, user *domain.User,
	kind mail.Kind, values map[string]string) error {
	event, err := s.notificationEvent(ctx, tenantID, user, kind, values)
	if err != nil {
		return err
	}
	return s.publisher.Publish(ctx, "notification", event)
}

// notificationEvent prepares a trusted, branded notification without sending it.
// Recovery completion can persist this envelope alongside the password commit;
// synchronous mail adapters are only invoked after completion.
func (s *Service) notificationEvent(ctx context.Context, tenantID string, user *domain.User,
	kind mail.Kind, values map[string]string) (mq.Event, error) {
	brand, err := s.brands.Published(ctx, tenantID)
	if err != nil {
		return mq.Event{}, err
	}
	subject, body, err := s.renderer.Render(mail.RenderSpec{
		Kind: kind, Language: languageFor(user, brand.Locale), Brand: brand.Brand, Values: values,
	})
	if err != nil {
		return mq.Event{}, err
	}
	note := notify.Notification{
		ID: newID("ntf"), TenantID: tenantID, Channel: "email", To: user.Email,
		Subject: subject, Template: string(kind), Data: map[string]string{"body": body, "template": string(kind)},
	}
	payload, err := json.Marshal(note)
	if err != nil {
		return mq.Event{}, err
	}
	return mq.NewEvent(mq.EventSpec{ID: newID("evt"), Type: mq.EventNotification, TenantID: tenantID, Payload: payload, Durable: true})
}

// languageFor 明确优先级：用户偏好语言、用户地区、租户已发布语言、默认中文。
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

// record 写审计事实；Details 只放非敏感元数据，绝不记 token / 邮箱明文。
func (s *Service) record(ctx context.Context, tenantID, userID, action, outcome string, details map[string]any) {
	if details == nil {
		details = map[string]any{}
	}
	if err := s.auditor.Record(ctx, notify.AuditEvent{
		ID: newID("aud"), TenantID: tenantID, ActorID: userID, Action: action,
		Resource: "account", Outcome: outcome, Details: details,
	}); err != nil {
		slog.Warn("account recovery audit failed", "action", action, "error", err)
	}
}

func (s *Service) resolveUser(ctx context.Context, identifier string) (*domain.User, error) {
	var (
		user *domain.User
		err  error
	)
	switch {
	case strings.Contains(identifier, "@"):
		user, err = s.users.GetByEmail(ctx, strings.ToLower(identifier))
	case isPhone(identifier):
		user, err = s.users.GetByPhone(ctx, identifier)
	default:
		user, err = s.users.GetByUsername(ctx, identifier)
		if errors.Is(err, usecase.ErrUserNotFound) {
			if lowered := strings.ToLower(identifier); lowered != identifier {
				user, err = s.users.GetByUsername(ctx, lowered)
			}
		}
	}
	return user, err
}

func isPhone(s string) bool {
	if len(s) < 7 || len(s) > 20 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func newToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func newID(prefix string) string {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return prefix + "_" + fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return prefix + "_" + base64.RawURLEncoding.EncodeToString(buf)
}

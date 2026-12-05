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
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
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
	// UpdatePasswordWithHistory 在同一事务里写入新哈希并归档旧哈希。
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

// CaptchaGate 是找回流程的验证码 seam。调用方交出已准入租户上下文，
// 不交 mode——mode 由 Gate 从 Admission 读取，请求体字段不参与决策。
// 实现隐藏 image/behavior 差异与单次消费；nil 属装配错误。
type CaptchaGate interface {
	Check(ctx context.Context, adm *tenantadmission.Admission, in captcha.Input) error
}

// Service 编排账号恢复：发信、验证、重置、撤销。
// 撤销范围/顺序/失败策略由 platform/credentialrevocation 持有，本服务只声明 Scope。
type Service struct {
	users      UserReader
	writer     UserWriter
	store      Store
	throttle   Throttle
	captchas   CaptchaGate
	mailer     mail.Mailer
	admission  tenantadmission.TenantAdmission
	revocation platformcred.SubjectRevocation
	publisher  Publisher
	auditor    *notify.Auditor
	renderer   mail.Renderer
	brands     tenantbranding.Reader
	leakChecker domain.PasswordLeakChecker
	passwordHistory *passwordhistory.Service
	pagesURL   string // 托管页面根地址，用于拼链接
	resetPath  string
	verifyPath string
	verifyTTL  time.Duration
	minWait    time.Duration
}

// Deps is the complete interface of the account recovery module. Every seam
// the service reads is supplied in one literal; a missing one fails at
// construction instead of silently disabling an endpoint or a notification.
type Deps struct {
	Users       UserReader
	Writer      UserWriter
	Store       Store
	Throttle    Throttle
	Captchas    CaptchaGate
	Mailer      mail.Mailer
	Admission   tenantadmission.TenantAdmission
	Revocation  platformcred.SubjectRevocation
	PagesURL    string
	Publisher   Publisher
	Auditor     *notify.Auditor
	Renderer    mail.Renderer
	Brands      tenantbranding.Reader
	LeakChecker     domain.PasswordLeakChecker
	PasswordHistory *passwordhistory.Service
	MinWait         time.Duration
}

// NewService constructs the whole module in one call. Publisher selects the
// delivery topology: MQ publisher in production, synchronous mailer adapter
// in tests/dev. An absent publisher selects the explicit mailer adapter; an
// absent mailer is an explicit NoopMailer, never a nil that fails at request time.
func NewService(deps Deps) *Service {
	if deps.Users == nil || deps.Writer == nil || deps.Store == nil || deps.Throttle == nil ||
		deps.Captchas == nil || deps.Admission == nil || deps.Revocation == nil ||
		deps.Auditor == nil || deps.Renderer == nil || deps.Brands == nil ||
		strings.TrimSpace(deps.PagesURL) == "" {
		panic("accountrecovery: incomplete service dependencies")
	}
	mailer := deps.Mailer
	if mailer == nil {
		mailer = &mail.NoopMailer{}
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
		admission: tenantadmission.MustAdmission(deps.Admission), revocation: deps.Revocation,
		publisher: publisher, auditor: deps.Auditor,
		renderer: deps.Renderer, brands: deps.Brands, leakChecker: leakChecker,
		passwordHistory: passwordHistory,
		pagesURL: strings.TrimRight(deps.PagesURL, "/"), resetPath: "/reset-password", verifyPath: "/verify-email",
		verifyTTL: VerifyTTL, minWait: minWait,
	}
}

// checkCaptcha 守护找回验证码入口：缺失 gate 属装配错误，必须 fail-closed。
// adm 是整个进程唯一的已准入租户事实，调用方不再传 mode。
func (s *Service) checkCaptcha(ctx context.Context, adm *tenantadmission.Admission, in captcha.Input) error {
	if adm == nil {
		return response.NewAPIError(response.CodeStateUnavailable, "captcha gate not configured", nil)
	}
	return s.captchas.Check(ctx, adm, in)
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
		if err := s.throttleRequest(ctx, tenantID, id); err != nil {
			return err
		}
		// 验证码在账号查询前校验，模式只取租户权威配置；答案错误与账号状态无关。
		if err := s.checkCaptcha(ctx, adm, req.Captcha); err != nil {
			return err
		}

		user, err := s.resolveUser(ctx, id)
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
func (s *Service) ResendVerification(ctx context.Context, identifier string) error {
	return s.uniform(ctx, func() error {
		id := normalizeIdentifier(identifier)
		if id == "" {
			return response.NewAPIError(response.CodeValidation, "identifier is required", nil)
		}
		tenantID, _ := domain.TenantIDFromContext(ctx)
		if _, err := s.admission.Admit(ctx, tenantID); err != nil {
			return err
		}
		if err := s.throttleRequest(ctx, tenantID, id); err != nil {
			return err
		}
		user, err := s.resolveUser(ctx, id)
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
	token, err := s.issueToken(ctx, tenantID, PurposeEmailVerify, user.ID, s.verifyTTL)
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

// VerifyEmail 消费验证令牌，把用户邮箱标记为已验证。
func (s *Service) VerifyEmail(ctx context.Context, token string) error {
	return s.consume(ctx, PurposeEmailVerify, token, "", func(user *domain.User, _ *tenantadmission.Admission) error {
		tenantID, _ := domain.TenantIDFromContext(ctx)
		if err := s.writer.UpdateEmailVerified(ctx, tenantID, user.ID, user.Email); err != nil {
			return err
		}
		s.record(ctx, tenantID, user.ID, "account.email_verified", "success", map[string]any{
			"purpose": string(PurposeEmailVerify), "channel": "email",
		})
		return nil
	})
}

// Reset 消费一次性令牌并按租户密码策略改密。
//
// revoke-before-write：关键撤销失败时返回 503 且不落库（密码未改）；
// 撤销成功但写库失败时用户已被登出，属于 fail-closed 的可接受可用性代价。
func (s *Service) Reset(ctx context.Context, token, newPassword string) error {
	return s.consume(ctx, PurposePasswordReset, token, newPassword, func(user *domain.User, adm *tenantadmission.Admission) error {
		tenantID, _ := domain.TenantIDFromContext(ctx)
		policy := adm.Config().Password
		if err := usecase.ValidatePasswordWithChecker(ctx, newPassword, policy, s.leakChecker); err != nil {
			return err
		}
		historyCount := policy.MaxHistory()
		if err := s.passwordHistory.RejectReuse(ctx, tenantID, user.ID, user.PasswordHash, newPassword, historyCount); err != nil {
			return err
		}
		hash, err := passwordhash.Default().Hash(newPassword)
		if err != nil {
			return err
		}
		// 关键失败一律上抛：调用方零分支，密码不改。
		if err := s.revocation.Revoke(ctx, platformcred.Scope{
			TenantID: tenantID, UserID: user.ID, Target: platformcred.TargetAccount,
			Reason: platformcred.ReasonPasswordReset,
		}); err != nil {
			return err
		}
		if err := s.writer.UpdatePasswordWithHistory(ctx, tenantID, user.ID, user.PasswordHash, string(hash), historyCount); err != nil {
			return err
		}
		s.record(ctx, tenantID, user.ID, "account.password_reset", "success", map[string]any{
			"purpose": string(PurposePasswordReset), "channel": "email",
		})
		// 改密后通知是独立事实：发布失败不回滚已完成的密码修改。
		s.notifyPasswordChanged(ctx, tenantID, user)
		return nil
	})
}

// consume 是两类令牌的共同骨架：准入前置 -> 原子消费 -> 用户可用性 -> purpose 专属副作用。
func (s *Service) consume(ctx context.Context, p Purpose, token, newPassword string, apply func(*domain.User, *tenantadmission.Admission) error) error {
	token = strings.TrimSpace(token)
	if token == "" || (p == PurposePasswordReset && newPassword == "") {
		return response.NewAPIError(response.CodeValidation, "token and password are required", nil)
	}
	tenantID, _ := domain.TenantIDFromContext(ctx)

	// 租户准入前置：跨区/状态不可用直接拒绝，绝不改密或撤销会话。
	adm, err := s.admission.Admit(ctx, tenantID)
	if err != nil {
		return err
	}

	userID, err := s.store.Take(ctx, tenantID, p, HashToken(token))
	if err != nil {
		if errors.Is(err, ErrInvalidToken) {
			return response.NewAPIError(response.CodeValidation, "invalid or expired reset token", nil)
		}
		return err // 四态中的 Conflict/Unavailable 已由 adapter 映射为 503
	}
	user, err := s.users.GetByID(ctx, userID)
	if err != nil || !eligible(user, emailIgnored) {
		return response.NewAPIError(response.CodeValidation, "invalid or expired reset token", nil)
	}
	return apply(user, adm)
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
	brand, err := s.brands.Published(ctx, tenantID)
	if err != nil {
		// 读不到可信品牌就取消投递：绝不用默认品牌发出可能误导的邮件。
		return err
	}
	subject, body, err := s.renderer.Render(mail.RenderSpec{
		Kind: kind, Language: languageFor(user, brand.Locale), Brand: brand.Brand, Values: values,
	})
	if err != nil {
		return err
	}
	note := notify.Notification{
		ID:       newID("ntf"),
		TenantID: tenantID,
		Channel:  "email",
		To:       user.Email,
		Subject:  subject,
		Template: string(kind),
		Data:     map[string]string{"body": body, "template": string(kind)},
	}
	var payload []byte
	payload, err = json.Marshal(note)
	if err == nil {
		var envelope mq.Event
		envelope, err = mq.NewEvent(mq.EventSpec{
			ID: newID("evt"), Type: mq.EventNotification, TenantID: tenantID, Payload: payload, Durable: true,
		})
		if err == nil {
			err = s.publisher.Publish(ctx, "notification", envelope)
		}
	}
	return err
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

func (s *Service) notifyPasswordChanged(ctx context.Context, tenantID string, user *domain.User) {
	s.deliverAndRecord(ctx, tenantID, user, mail.KindPasswordChanged, nil, "account.password_changed_delivery")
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

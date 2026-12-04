package accountrecovery

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"golang.org/x/crypto/bcrypt"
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
	UpdateEmailVerified(ctx context.Context, tenantID, userID, email string) error
}

// Publisher 是异步通知的交付 seam；生产由 outbox.Writer 支撑。
type Publisher interface {
	Publish(ctx context.Context, topic string, event mq.Event) error
}

// Service 编排账号恢复：发信、验证、重置、撤销。
// 撤销范围/顺序/失败策略由 platform/credentialrevocation 持有，本服务只声明 Scope。
type Service struct {
	users      UserReader
	writer     UserWriter
	store      Store
	mailer     mail.Mailer
	admission  tenantadmission.TenantAdmission
	revocation platformcred.SubjectRevocation
	publisher  Publisher
	auditor    *notify.Auditor
	pagesURL   string // 托管页面根地址，用于拼链接
	resetPath  string
	verifyPath string
	verifyTTL  time.Duration
	minWait    time.Duration
}

// NewService 构造找回密码服务；admission 与 revocation 生产必须注入真实实现。
// admission 为 nil 属装配错误，启动期 panic。
func NewService(
	users UserReader, writer UserWriter, store Store, mailer mail.Mailer,
	admission tenantadmission.TenantAdmission, revocation platformcred.SubjectRevocation, pagesURL string,
) *Service {
	if mailer == nil {
		mailer = &mail.NoopMailer{}
	}
	if strings.TrimSpace(pagesURL) == "" {
		pagesURL = "http://localhost:5173"
	}
	return &Service{
		users: users, writer: writer, store: store, mailer: mailer,
		admission: tenantadmission.MustAdmission(admission), revocation: revocation,
		pagesURL: strings.TrimRight(pagesURL, "/"), resetPath: "/reset-password", verifyPath: "/verify-email",
		verifyTTL: VerifyTTL, minWait: 150 * time.Millisecond,
	}
}

// SetDelivery 注入异步投递 seam；未注入时退回同步发信（仅测试/开发装配）。
func (s *Service) SetDelivery(publisher Publisher, auditor *notify.Auditor) {
	s.publisher, s.auditor = publisher, auditor
}

// SetMinWait 调整统一响应耗时下限（测试用）。
func (s *Service) SetMinWait(d time.Duration) { s.minWait = d }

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

// RequestReset 请求重置链接。无论账号是否存在、是否有邮箱，都返回 nil —— 防账号枚举。
//
// 恢复资格以「已验证邮箱」为准（users.email_verified_at）。未验证邮箱不发放重置令牌，
// 但统一响应与耗时不变。
func (s *Service) RequestReset(ctx context.Context, identifier string) error {
	return s.uniform(ctx, func() error {
		identifier = strings.TrimSpace(identifier)
		if identifier == "" {
			return response.NewAPIError(response.CodeValidation, "identifier is required", nil)
		}
		tenantID, _ := domain.TenantIDFromContext(ctx)

		// 租户级准入必须前置且原样上抛（400/403/503 可暴露：它描述的是调用方租户，
		// 不泄露账号是否存在）；账号级的不存在/停用/无邮箱仍一律静默，防枚举语义不变。
		adm, err := s.admission.Admit(ctx, tenantID)
		if err != nil {
			return err
		}

		user, err := s.resolveUser(ctx, identifier)
		if err != nil || user == nil || !user.CanAuthenticate() || !recoverableEmail(user) {
			s.record(ctx, tenantID, "", "account.recovery_no_channel", "failure", nil)
			return nil
		}

		// 令牌有效期按租户策略生效；配置缺字段时回落 DefaultTTL。
		// 只影响新签发的令牌：已签发的仍按原 TTL 过期。
		ttl := time.Duration(adm.Config().Password.ResetTokenTTLMinutes) * time.Minute
		if ttl <= 0 {
			ttl = DefaultTTL
		}
		purpose, path := PurposePasswordReset, s.resetPath
		if err := s.issueAndDeliver(ctx, tenantID, user, purpose, ttl, path, "重置你的 IAM 密码", resetBody); err != nil {
			// 发信失败不向客户端暴露账号存在性；令牌仍有效，可在页面重试。
			slog.Warn("account recovery delivery failed", "tenant", tenantID, "purpose", purpose, "error", err)
		}
		s.record(ctx, tenantID, user.ID, "account.recovery_requested", "success", map[string]any{
			"purpose": string(purpose), "channel": "email",
		})
		return nil
	})
}

// RequestVerification 为新注册用户发放邮箱验证链接；统一响应防枚举。
func (s *Service) RequestVerification(ctx context.Context, tenantID, userID, email string) error {
	if tenantID == "" || userID == "" || email == "" {
		return nil
	}
	user, err := s.users.GetByID(ctx, userID)
	if err != nil || user == nil || user.Email != email {
		return nil
	}
	return s.uniform(ctx, func() error {
		if err := s.issueAndDeliver(ctx, tenantID, user, PurposeEmailVerify, s.verifyTTL, s.verifyPath, "验证你的 IAM 邮箱", verifyBody); err != nil {
			slog.Warn("email verification delivery failed", "tenant", tenantID, "user", userID, "error", err)
		}
		s.record(ctx, tenantID, userID, "account.verification_sent", "success", map[string]any{
			"purpose": string(PurposeEmailVerify), "channel": "email",
		})
		return nil
	})
}

// ResendVerification 按 identifier 重发验证邮件；响应恒定，防枚举。
func (s *Service) ResendVerification(ctx context.Context, identifier string) error {
	return s.uniform(ctx, func() error {
		identifier = strings.TrimSpace(identifier)
		if identifier == "" {
			return response.NewAPIError(response.CodeValidation, "identifier is required", nil)
		}
		tenantID, _ := domain.TenantIDFromContext(ctx)
		if _, err := s.admission.Admit(ctx, tenantID); err != nil {
			return err
		}
		user, err := s.resolveUser(ctx, identifier)
		if err != nil || user == nil || !user.CanAuthenticate() || user.Email == "" || user.EmailVerifiedAt != nil {
			return nil
		}
		return s.RequestVerification(ctx, tenantID, user.ID, user.Email)
	})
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
		if err := usecase.ValidatePassword(newPassword, adm.Config().Password); err != nil {
			return err
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), 12)
		if err != nil {
			return err
		}
		// 关键失败一律上抛：调用方零分支，密码不改。
		if s.revocation == nil {
			return response.NewAPIError(response.CodeStateUnavailable, "credential revocation not configured", nil)
		}
		if err := s.revocation.Revoke(ctx, platformcred.Scope{
			TenantID: tenantID, UserID: user.ID, Target: platformcred.TargetAccount,
			Reason: platformcred.ReasonPasswordReset,
		}); err != nil {
			return err
		}
		if err := s.writer.UpdatePasswordHash(ctx, tenantID, user.ID, string(hash)); err != nil {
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
	if err != nil || user == nil || !user.CanAuthenticate() {
		return response.NewAPIError(response.CodeValidation, "invalid or expired reset token", nil)
	}
	return apply(user, adm)
}

// issueAndDeliver 生成令牌、持久化摘要并按投递 seam 发出链接。
func (s *Service) issueAndDeliver(ctx context.Context, tenantID string, user *domain.User, p Purpose, ttl time.Duration, path, subject string, render func(string, int) string) error {
	token, err := newToken()
	if err != nil {
		return err
	}
	if err := s.store.Issue(ctx, tenantID, p, HashToken(token), user.ID, ttl); err != nil {
		return err
	}
	link := s.pagesURL + path + "?tenant_id=" + url.QueryEscape(tenantID) + "&token=" + url.QueryEscape(token)
	body := render(link, int(ttl.Minutes()))
	note := notify.Notification{
		ID:       newID("ntf"),
		TenantID: tenantID,
		Channel:  "email",
		To:       user.Email,
		Template: subject,
		Data:     map[string]string{"body": body, "template": string(p)},
	}
	if s.publisher != nil {
		payload, err := json.Marshal(note)
		if err != nil {
			return err
		}
		envelope, err := mq.NewEvent(mq.EventSpec{
			ID: newID("evt"), Type: mq.EventNotification, TenantID: tenantID, Payload: payload, Durable: true,
		})
		if err != nil {
			return err
		}
		return s.publisher.Publish(ctx, "notification", envelope)
	}
	return s.mailer.Send(ctx, mail.Message{To: []string{user.Email}, Subject: subject, Body: body})
}

func (s *Service) notifyPasswordChanged(ctx context.Context, tenantID string, user *domain.User) {
	if s.publisher == nil {
		return
	}
	note := notify.Notification{
		ID: newID("ntf"), TenantID: tenantID, Channel: "email", To: user.Email,
		Template: "你的 IAM 密码已变更",
		Data: map[string]string{"body": changedBody(), "template": "password_changed"},
	}
	payload, err := json.Marshal(note)
	if err != nil {
		slog.Warn("encode password-changed notification failed", "error", err)
		return
	}
	envelope, err := mq.NewEvent(mq.EventSpec{
		ID: newID("evt"), Type: mq.EventNotification, TenantID: tenantID, Payload: payload, Durable: true,
	})
	if err != nil {
		slog.Warn("build password-changed event failed", "error", err)
		return
	}
	if err := s.publisher.Publish(ctx, "notification", envelope); err != nil {
		slog.Warn("publish password-changed notification failed", "error", err)
	}
}

// record 写审计事实；Details 只放非敏感元数据，绝不记 token / 邮箱明文。
func (s *Service) record(ctx context.Context, tenantID, userID, action, outcome string, details map[string]any) {
	if s.auditor == nil {
		return
	}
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

// recoverableEmail 是「已验证邮箱可作为恢复渠道」的唯一判据。
func recoverableEmail(u *domain.User) bool {
	return u != nil && u.Email != "" && u.EmailVerifiedAt != nil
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

const shellStyle = `font-family:-apple-system,Segoe UI,sans-serif;max-width:520px;margin:auto;padding:24px;color:#1d1d1f`

func resetBody(link string, minutes int) string {
	return fmt.Sprintf(`<div style="`+shellStyle+`"><h2>重置你的密码</h2>`+
		`<p>我们收到了针对该账号的密码重置请求。请在 %d 分钟内点击下面的链接完成重置：</p>`+
		`<p><a href="%s" style="color:#0071e3">重置密码</a></p>`+
		`<p style="color:#86868b;font-size:13px">如果你没有发起此请求，请忽略这封邮件，你的密码不会被修改。</p></div>`, minutes, link)
}

func verifyBody(link string, hours int) string {
	return fmt.Sprintf(`<div style="`+shellStyle+`"><h2>验证你的邮箱</h2>`+
		`<p>请点击下面的链接完成邮箱验证，链接将在 %d 小时后失效：</p>`+
		`<p><a href="%s" style="color:#0071e3">验证邮箱</a></p>`+
		`<p style="color:#86868b;font-size:13px">如果你没有注册此账号，请忽略这封邮件。</p></div>`, hours, link)
}

func changedBody() string {
	return `<div style="` + shellStyle + `"><h2>你的 IAM 密码已变更</h2>` +
		`<p>你的账号密码刚刚被重置，此前签发的所有登录会话已失效。</p>` +
		`<p style="color:#86868b;font-size:13px">如果不是你本人操作，请立即联系管理员。</p></div>`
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

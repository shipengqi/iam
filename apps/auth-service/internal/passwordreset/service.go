package passwordreset

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"golang.org/x/crypto/bcrypt"
)

// UserReader / UserWriter 只取重置流程需要的能力，便于测试桩实现。
type UserReader interface {
	GetByID(ctx context.Context, id string) (*domain.User, error)
	GetByEmail(ctx context.Context, email string) (*domain.User, error)
	GetByPhone(ctx context.Context, phone string) (*domain.User, error)
	GetByUsername(ctx context.Context, username string) (*domain.User, error)
}

type UserWriter interface {
	UpdatePasswordHash(ctx context.Context, tenantID, userID, passwordHash string) error
}

// Service 编排找回密码：发信、重置、撤销。
// 撤销范围/顺序/失败策略由 platform/credentialrevocation 持有，本服务只声明 Scope。
type Service struct {
	users      UserReader
	writer     UserWriter
	store      Store
	mailer     mail.Mailer
	admission  tenantadmission.TenantAdmission
	revocation platformcred.SubjectRevocation
	pagesURL   string // 托管页面根地址，用于拼重置链接
	resetPath  string // 页面内重置路由
	ttl        time.Duration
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
		pagesURL: strings.TrimRight(pagesURL, "/"), resetPath: "/reset-password",
		ttl: DefaultTTL,
	}
}

// SetTTL 调整令牌有效期（测试用）。
func (s *Service) SetTTL(ttl time.Duration) {
	if ttl > 0 {
		s.ttl = ttl
	}
}

// RequestReset 请求重置。无论账号是否存在、是否有邮箱，都返回 nil —— 防账号枚举。
// 发信失败只记录并返回 nil；只有 store 故障等系统错误才向上暴露。
func (s *Service) RequestReset(ctx context.Context, identifier string) error {
	identifier = strings.TrimSpace(identifier)
	if identifier == "" {
		return response.NewAPIError(response.CodeValidation, "identifier is required", nil)
	}
	tenantID, _ := domain.TenantIDFromContext(ctx)

	// 租户级准入必须前置且原样上抛（400/403/503 可暴露：它描述的是调用方租户，
	// 不泄露账号是否存在）；账号级的不存在/停用/无邮箱仍一律静默，防枚举语义不变。
	if _, err := s.admission.Admit(ctx, tenantID); err != nil {
		return err
	}

	user, err := s.resolveUser(ctx, identifier)
	if err != nil || user == nil || user.Status != "active" || user.Email == "" {
		return nil // 防枚举：不存在/停用/无邮箱一律静默
	}

	token, err := newToken()
	if err != nil {
		return err
	}
	if err := s.store.Save(ctx, tenantID, HashToken(token), user.ID, s.ttl); err != nil {
		return err
	}

	link := s.pagesURL + s.resetPath + "?tenant_id=" + url.QueryEscape(tenantID) + "&token=" + url.QueryEscape(token)
	body := fmt.Sprintf(
		`<div style="font-family:-apple-system,Segoe UI,sans-serif;max-width:520px;margin:auto;padding:24px;color:#1d1d1f">`+
			`<h2>重置你的密码</h2><p>我们收到了针对该账号的密码重置请求。请在 %d 分钟内点击下面的链接完成重置：</p>`+
			`<p><a href="%s" style="color:#0071e3">重置密码</a></p>`+
			`<p style="color:#86868b;font-size:13px">如果你没有发起此请求，请忽略这封邮件，你的密码不会被修改。</p></div>`,
		int(s.ttl.Minutes()), link,
	)
	// 发信失败不向客户端暴露账号存在性；令牌仍有效，可在页面重试。
	_ = s.mailer.Send(ctx, mail.Message{
		To: []string{user.Email}, Subject: "重置你的 IAM 密码", Body: body,
	})
	return nil
}

// Reset 消费一次性令牌并按租户密码策略改密。
//
// revoke-before-write：关键撤销失败时返回 503 且不落库（密码未改）；
// 撤销成功但写库失败时用户已被登出，属于 fail-closed 的可接受可用性代价。
func (s *Service) Reset(ctx context.Context, token, newPassword string) error {
	token = strings.TrimSpace(token)
	if token == "" || newPassword == "" {
		return response.NewAPIError(response.CodeValidation, "token and password are required", nil)
	}
	tenantID, _ := domain.TenantIDFromContext(ctx)

	// 租户准入前置：跨区/状态不可用直接拒绝，绝不改密或撤销会话。
	adm, err := s.admission.Admit(ctx, tenantID)
	if err != nil {
		return err
	}
	cfg := adm.Config()

	userID, err := s.store.Take(ctx, tenantID, HashToken(token))
	if err != nil {
		if errors.Is(err, ErrInvalidToken) {
			return response.NewAPIError(response.CodeValidation, "invalid or expired reset token", nil)
		}
		return err // 四态中的 Conflict/Unavailable 已由 adapter 映射为 503
	}
	user, err := s.users.GetByID(ctx, userID)
	if err != nil || user == nil || user.Status != "active" {
		return response.NewAPIError(response.CodeValidation, "invalid or expired reset token", nil)
	}

	if err := usecase.ValidatePassword(newPassword, cfg.Password); err != nil {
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
	return nil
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

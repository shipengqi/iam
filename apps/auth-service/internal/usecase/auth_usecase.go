// Package usecase 实现认证核心业务：登录、注册、验证码校验、账号枚举防护。
package usecase

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"golang.org/x/crypto/bcrypt"
)

// UserReader 是 auth-service 读取用户的最小接口。
// 生产实现直读数据库（共享 domain），测试用内存桩。
type UserReader interface {
	GetByPhone(ctx context.Context, phone string) (*domain.User, error)
	GetByEmail(ctx context.Context, email string) (*domain.User, error)
	GetByUsername(ctx context.Context, username string) (*domain.User, error)
	GetByID(ctx context.Context, id string) (*domain.User, error)
	ExistsByPhone(ctx context.Context, phone string) (bool, error)
	ExistsByEmail(ctx context.Context, email string) (bool, error)
}

// UserWriter 注册时创建用户。
type UserWriter interface {
	Create(ctx context.Context, u *domain.User) error
}

// ConfigReader 按租户加载可配置策略（SSO 开关、密码强度、登录保护）。
// 未注入时使用安全基线默认值，保持向后兼容。
type ConfigReader interface {
	GetConfig(ctx context.Context, tenantID string) (domain.TenantConfig, error)
}

// BehaviorVerifier 校验点选验证码坐标，由 captcha.BehaviorGenerator 实现。
type BehaviorVerifier interface {
	Verify(id string, x, y int) (bool, error)
}

var errNotFound = errors.New("user not found")

// AuthUsecase 编排登录与注册。
type AuthUsecase struct {
	reader    UserReader
	writer    UserWriter
	captchas  captcha.Store
	lockout   *lockout.Service
	admission tenantadmission.TenantAdmission
	behavior  BehaviorVerifier
	// challenges 可选注入；未注入时跳过 MFA 判定（兼容既有单测与旧装配）。
	challenges mfachallenge.Store
	// 失败几次后要求验证码（0 表示禁用），仅当未注入 Admission 时生效
	captchaAfter int
}

func NewAuthUsecase(reader UserReader, writer UserWriter, captchas captcha.Store, lock *lockout.Service) *AuthUsecase {
	return &AuthUsecase{reader: reader, writer: writer, captchas: captchas, lockout: lock, captchaAfter: 3}
}

// SetAdmission 注入租户准入 seam。这是生产路径唯一的租户配置入口：
// 拿到 *Admission 才继续，任何错误原样上抛，结构上无法再用默认配置降级放行。
func (u *AuthUsecase) SetAdmission(a tenantadmission.TenantAdmission) { u.admission = a }

// SetBehaviorVerifier 注入点选验证码校验器，未注入时 behavior 模式不可用。
func (u *AuthUsecase) SetBehaviorVerifier(v BehaviorVerifier) { u.behavior = v }

// SetCaptchaAfter 调整触发验证码的失败次数阈值（仅未注入 Admission 时生效）。
func (u *AuthUsecase) SetCaptchaAfter(n int) { u.captchaAfter = n }

// SetChallengeStore 注入登录阶段强制 MFA 挑战 store。
// 生产 main.go 必须显式注入；未注入时保持旧行为（不签发挑战）。
func (u *AuthUsecase) SetChallengeStore(s mfachallenge.Store) { u.challenges = s }

// configFor 加载已准入的租户配置；未注入 Admission 时返回仅含 captchaAfter 的最小化配置。
// 注意：Admit 的任何错误（403/503）都原样返回，调用方禁止降级。
func (u *AuthUsecase) configFor(ctx context.Context) (domain.TenantConfig, error) {
	if u.admission != nil {
		tid, _ := domain.TenantIDFromContext(ctx)
		adm, err := u.admission.Admit(ctx, tid)
		if err != nil {
			return domain.TenantConfig{}, err
		}
		return adm.Config(), nil
	}
	cfg := domain.DefaultTenantConfig()
	cfg.Login.CaptchaAfter = u.captchaAfter
	return cfg, nil
}

// LoginInput 登录请求。Identifier 可为手机号、邮箱或用户名。
type LoginInput struct {
	Identifier  string
	Password    string
	CaptchaID   string
	CaptchaMode string
	CaptchaAns  string
	CaptchaX    int
	CaptchaY    int
}

// LoginResult 登录成功返回用户与是否需要强制改密等信息。
type LoginResult struct {
	User        *domain.User
	NeedsRehash bool
}

// Login 校验账密。账号枚举防护：无论账号是否存在、密码是否错误，统一返回同一错误。
func (u *AuthUsecase) Login(ctx context.Context, in LoginInput) (*LoginResult, error) {
	identifier := strings.TrimSpace(in.Identifier)
	if identifier == "" || in.Password == "" {
		return nil, response.NewAPIError(response.CodeValidation, "identifier and password are required", nil)
	}

	// 租户准入前置：跨区/状态不可用立即拒绝，不触碰 lockout / UserReader。
	cfg, err := u.configFor(ctx)
	if err != nil {
		return nil, err
	}

	// 锁定检查：用 identifier 作为 key（生产应结合 tenant + 规范化标识）。
	lockKey := lockKey(ctx, identifier)
	status, err := u.lockout.Check(ctx, lockKey)
	if err != nil {
		return nil, err
	}
	if status.Locked {
		return nil, response.NewAPIError(response.CodeForbidden, "account temporarily locked", map[string]any{
			"locked_until": status.LockedUntil,
		})
	}

	// 验证码要求：阈值来自已准入配置（默认 3，0 表示禁用）。
	if cfg.Login.CaptchaAfter > 0 && status.Failures >= cfg.Login.CaptchaAfter {
		if in.CaptchaID == "" {
			return nil, response.NewAPIError(response.CodeValidation, "captcha required", nil)
		}
		var ok bool
		if captcha.ParseMode(in.CaptchaMode) == captcha.ModeBehavior {
			if in.CaptchaX <= 0 && in.CaptchaY <= 0 {
				return nil, response.NewAPIError(response.CodeValidation, "captcha coordinate required", nil)
			}
			if u.behavior == nil {
				return nil, response.NewAPIError(response.CodeInternal, "behavior captcha is not configured", nil)
			}
			ok, err = u.behavior.Verify(in.CaptchaID, in.CaptchaX, in.CaptchaY)
		} else {
			if in.CaptchaAns == "" {
				return nil, response.NewAPIError(response.CodeValidation, "captcha required", nil)
			}
			ok, err = u.captchas.Verify(ctx, in.CaptchaID, in.CaptchaAns)
		}
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, response.NewAPIError(response.CodeValidation, "invalid captcha", nil)
		}
	}

	user, err := u.resolveUser(ctx, identifier)
	if err != nil {
		u.recordFailure(ctx, lockKey)
		return nil, invalidCredentials()
	}
	if user.Status != "active" {
		u.recordFailure(ctx, lockKey)
		return nil, invalidCredentials()
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(in.Password)); err != nil {
		u.recordFailure(ctx, lockKey)
		return nil, invalidCredentials()
	}

	// 密码正确但需强制 MFA：签发一次性挑战并中止登录。
	// 绝不签发 access/refresh token、不保存 refresh token、不建会话；
	// Issue 的任何错误（400/503）原样上抛，fail-closed。
	if u.challenges != nil && (user.MFAEnabled || cfg.Auth.RequireMFA) {
		token, err := u.challenges.Issue(ctx, tenantID(ctx), user.ID)
		if err != nil {
			return nil, err
		}
		return nil, response.NewAPIError(response.CodeNeedsMFA, "MFA verification required", map[string]any{
			"mfa_token": token,
			"expires_in": mfachallenge.ExpiresInSeconds,
		})
	}

	// 登录成功：清除失败计数。
	_ = u.lockout.Clear(ctx, lockKey)
	return &LoginResult{
		User:        user,
		NeedsRehash: needsRehash(user.PasswordHash),
	}, nil
}

func (u *AuthUsecase) recordFailure(ctx context.Context, key string) {
	_, _, _ = u.lockout.RecordFailure(ctx, key)
}

func invalidCredentials() error {
	return response.NewAPIError(response.CodeValidation, "invalid identifier or password", nil)
}

func (u *AuthUsecase) resolveUser(ctx context.Context, identifier string) (*domain.User, error) {
	var (
		user *domain.User
		err  error
	)
	switch {
	case strings.Contains(identifier, "@"):
		user, err = u.reader.GetByEmail(ctx, strings.ToLower(identifier))
	case isPhone(identifier):
		user, err = u.reader.GetByPhone(ctx, identifier)
	default:
		user, err = u.reader.GetByUsername(ctx, identifier)
	}
	if err != nil {
		return nil, errNotFound
	}
	return user, nil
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

func needsRehash(hash string) bool {
	cost, err := bcrypt.Cost([]byte(hash))
	return err != nil || cost < 12
}

type RegisterInput struct {
	Phone       string
	Email       string
	Password    string
	DisplayName string
}

// Register 注册新用户。验证码由 Handler 层先校验（发码/验码走 captcha.Store）。
func (u *AuthUsecase) Register(ctx context.Context, in RegisterInput) (*domain.User, error) {
	phone := strings.TrimSpace(in.Phone)
	email := strings.ToLower(strings.TrimSpace(in.Email))
	if phone == "" && email == "" {
		return nil, response.NewAPIError(response.CodeValidation, "phone or email is required", nil)
	}
	// 租户准入前置：跨区/状态不可用立即拒绝，不做任何用户存在性探测。
	cfg, err := u.configFor(ctx)
	if err != nil {
		return nil, err
	}
	if phone != "" {
		exists, err := u.reader.ExistsByPhone(ctx, phone)
		if err != nil {
			return nil, err
		}
		if exists {
			// 账号枚举防护：注册也不明确暴露"已存在"，统一提示发送验证码环节。
			return nil, response.NewAPIError(response.CodeValidation, "unable to register with this identifier", nil)
		}
	}
	if email != "" {
		exists, err := u.reader.ExistsByEmail(ctx, email)
		if err != nil {
			return nil, err
		}
		if exists {
			return nil, response.NewAPIError(response.CodeValidation, "unable to register with this identifier", nil)
		}
	}
	if !cfg.Auth.AllowRegister {
		return nil, response.NewAPIError(response.CodeForbidden, "registration is disabled for this tenant", nil)
	}
	if err := validatePassword(in.Password, cfg.Password); err != nil {
		return nil, err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(in.Password), 12)
	if err != nil {
		return nil, err
	}
	username := phone
	if username == "" {
		username = strings.Split(email, "@")[0]
	}
	now := time.Now().UTC()
	user := &domain.User{
		ID: newID("u"), TenantID: tenantID(ctx), Username: username,
		Phone: phone, Email: email, PasswordHash: string(hash),
		DisplayName: strings.TrimSpace(in.DisplayName), Status: "active",
		CreatedAt: now, UpdatedAt: now,
	}
	if user.DisplayName == "" {
		user.DisplayName = username
	}
	if err := u.writer.Create(ctx, user); err != nil {
		return nil, err
	}
	return user, nil
}

func lockKey(ctx context.Context, identifier string) string {
	tid, _ := domain.TenantIDFromContext(ctx)
	return tid + ":" + strings.ToLower(identifier)
}

func tenantID(ctx context.Context) string {
	tid, _ := domain.TenantIDFromContext(ctx)
	return tid
}

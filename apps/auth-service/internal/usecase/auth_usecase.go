// Package usecase 实现认证核心业务：登录、注册、验证码校验、账号枚举防护。
package usecase

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/orgmfapolicy"
	"github.com/iam-platform/iam/apps/auth-service/internal/pending"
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

// BehaviorVerifier 校验点选验证码坐标，由 captcha.BehaviorGenerator 实现。
type BehaviorVerifier interface {
	Verify(id string, x, y int) (bool, error)
}

// ErrUserNotFound 是 UserReader 表达「账号不存在」的唯一哨兵。
// 其他错误（DB 不可用等）必须原样返回，由 Login 映射为 503。
var ErrUserNotFound = errors.New("user not found")

// dummyPasswordHash 让「用户不存在」与「密码错误」走同一条 bcrypt 路径，
// 消除以响应耗时区分账号是否存在的旁路。cost 与实际密码哈希一致（12）。
var dummyPasswordHash = mustDummyHash()

func mustDummyHash() string {
	hash, err := bcrypt.GenerateFromPassword([]byte("iam-dummy-password-never-used"), 12)
	if err != nil {
		panic("usecase: generate dummy password hash: " + err.Error())
	}
	return string(hash)
}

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
	// factors 读取用户实际拥有的因子；未注入时按旧语义假定存在 TOTP。
	// 生产 main.go 必须注入，否则「只有 Passkey 的用户被要求 TOTP」无法消除。
	factors authn.FactorReader
	// orgPolicies 读取用户所属组织的 MFA 加强要求；未注入时按「无组织加强」处理。
	// 生产装配必须注入，否则组织级 MFA 策略不生效。
	orgPolicies orgmfapolicy.Reader
}

// Deps is the complete interface of this module. A caller that supplies Deps
// cannot omit the MFA pieces and silently fall back to "no MFA" behaviour.
// Tenant policy has one source: the Admit result from Admission.
type Deps struct {
	Reader     UserReader
	Writer     UserWriter
	Captchas   captcha.Store
	Lockout    *lockout.Service
	Admission  tenantadmission.TenantAdmission
	Challenges  mfachallenge.Store
	Factors     authn.FactorReader
	OrgPolicies orgmfapolicy.Reader
	Behavior    BehaviorVerifier
}

// New constructs the module from one dependency value. Required dependencies
// are checked here, at construction, rather than discovered on a request.
func New(deps Deps) *AuthUsecase {
	if deps.Reader == nil || deps.Writer == nil || deps.Captchas == nil || deps.Lockout == nil ||
		deps.Challenges == nil || deps.Factors == nil || deps.Behavior == nil {
		panic("usecase: incomplete dependencies")
	}
	return &AuthUsecase{
		reader: deps.Reader, writer: deps.Writer, captchas: deps.Captchas,
		lockout: deps.Lockout, admission: tenantadmission.MustAdmission(deps.Admission),
		challenges: deps.Challenges, factors: deps.Factors,
		orgPolicies: deps.OrgPolicies, behavior: deps.Behavior,
	}
}

// NewAuthUsecase is the legacy five-argument constructor kept for unit tests
// that intentionally exercise the pre-MFA path. Production composition uses New.
func NewAuthUsecase(reader UserReader, writer UserWriter, captchas captcha.Store,
	lock *lockout.Service, admission tenantadmission.TenantAdmission) *AuthUsecase {
	return &AuthUsecase{
		reader: reader, writer: writer, captchas: captchas, lockout: lock,
		admission: tenantadmission.MustAdmission(admission),
	}
}

// SetBehaviorVerifier 注入点选验证码校验器，未注入时 behavior 模式不可用。
func (u *AuthUsecase) SetBehaviorVerifier(v BehaviorVerifier) { u.behavior = v }

// SetChallengeStore 注入登录阶段待完成事务 store。
// 生产 main.go 必须显式注入；未注入时保持旧行为（不签发挑战）。
func (u *AuthUsecase) SetChallengeStore(s mfachallenge.Store) { u.challenges = s }

// SetFactorReader 注入用户因子可用性读取器。
// 生产 main.go 必须注入；未注入时按旧语义假定「密码 + TOTP 可用」，
// 仅用于未接 MFA 的旧装配与单测，不能作为「不要求用户不拥有的因子」的依据。
func (u *AuthUsecase) SetFactorReader(r authn.FactorReader) { u.factors = r }

// SetOrgPolicyReader 注入组织级 MFA 策略读取器。生产装配必须显式注入。
func (u *AuthUsecase) SetOrgPolicyReader(r orgmfapolicy.Reader) { u.orgPolicies = r }

// configFor 加载已准入的租户配置。
// Admit 的任何错误（403/503）都原样返回，调用方禁止降级——结构上没有第二条路径。
func (u *AuthUsecase) configFor(ctx context.Context) (domain.TenantConfig, error) {
	tid, _ := domain.TenantIDFromContext(ctx)
	adm, err := u.admission.Admit(ctx, tid)
	if err != nil {
		return domain.TenantConfig{}, err
	}
	return adm.Config(), nil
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
	// Authorization 是原授权请求条件（SSO 关闭时完成本次授权必需）。
	// 它由服务端在 /authorize 已校验过的参数构成，不接受浏览器自造的客户端绑定。
	Authorization *authtxn.Binding
}

// LoginResult 登录成功返回用户与真实认证事实。
type LoginResult struct {
	User        *domain.User
	NeedsRehash bool
	// NeedsEmailVerification 表示密码正确但租户策略要求先验证邮箱。
	// 它是「认证未完成」标志：签发方必须短路，不得交付会话或 Token。
	NeedsEmailVerification bool
	// Context 是本次已确认的认证事实（密码，可能还有补充因子）。
	// 签发方只消费它，不再自己推断「MFA 是否完成」。
	Context authn.Context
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

	// 失败计数的 key 在准入后确定：能解析到用户就按 userID，让手机号/邮箱/
	// 用户名三种标识归到同一把锁（换标识无法绕过）；解析不到才按 identifier
	// 计，防止对不存在标识的洪水尝试。用户解析结果在下面复用，不重复查库。
	user, resolveErr := u.resolveUser(ctx, identifier)
	// 权威账号状态读不到是服务不可用，不是「密码错误」：不能返回业务错误，
	// 更不能因此对合法用户累加失败计数并把他锁死。
	if resolveErr != nil && !errors.Is(resolveErr, ErrUserNotFound) {
		return nil, response.NewAPIError(response.CodeStateUnavailable, "account state temporarily unavailable", nil)
	}
	lockKey := lockout.IdentifierKey(tenantID(ctx), identifier)
	if resolveErr == nil && user != nil {
		lockKey = lockout.UserKey(tenantID(ctx), user.ID)
	}
	status, err := u.lockout.Check(ctx, lockKey)
	if err != nil {
		return nil, err
	}
	if status.Locked {
		// 未认证端点不暴露账号存在性与精确解锁时间：details 留空，文案与
		// 其它认证失败一致。管理员端查看 locked_until 走 admin API，不走这里。
		return nil, response.NewAPIError(response.CodeAccountLocked, "sign-in failed", nil)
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

	if resolveErr != nil || user == nil {
		// 始终做一次同成本的 bcrypt 比较，避免响应时间泄露账号是否存在。
		_ = bcrypt.CompareHashAndPassword([]byte(dummyPasswordHash), []byte(in.Password))
		u.recordFailure(ctx, lockKey, cfg.Login)
		return nil, invalidCredentials()
	}
	if !user.CanAuthenticate() {
		u.recordFailure(ctx, lockKey, cfg.Login)
		return nil, invalidCredentials()
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(in.Password)); err != nil {
		u.recordFailure(ctx, lockKey, cfg.Login)
		return nil, invalidCredentials()
	}

	// 密码正确：本次认证事实只有「密码」这一条，不能据此推断 MFA 已完成。
	subject := authn.NewContext(tenantID(ctx), user.ID, user.CredentialVersion, time.Now().UTC(), authn.MethodPassword)

	// 邮箱验证是租户级的认证前置条件：策略开启且用户邮箱未验证时，
	// 密码虽正确仍不得签发任何凭据。判据与账号恢复共用 users.email_verified_at。
	needsVerify := cfg.Auth.RequireVerifiedEmail && user.Email != "" && user.EmailVerifiedAt == nil

	// 未接待完成事务 store（旧装配/单测）：保持历史行为，不做 MFA 判定。
	if u.challenges == nil {
		_ = u.lockout.Clear(ctx, lockKey)
		return &LoginResult{User: user, NeedsRehash: needsRehash(user.PasswordHash),
			NeedsEmailVerification: needsVerify, Context: subject}, nil
	}

	decision, err := u.decide(ctx, subject, user.MFARequired, cfg)
	if err != nil {
		return nil, err
	}
	if decision.Complete() {
		_ = u.lockout.Clear(ctx, lockKey)
		return &LoginResult{User: user, NeedsRehash: needsRehash(user.PasswordHash),
			NeedsEmailVerification: needsVerify, Context: subject}, nil
	}

	// 未完成：只把判定交给 pending module，绝不签发任何 Token/会话。
	// 目的、原因码、文案、因子与 envelope 全部由该 module 按 state 统一映射。
	return nil, pending.Begin(
		domain.WithCredentialVersion(ctx, user.CredentialVersion),
		u.challenges, subject, in.Authorization, decision)
}

// Decide 按当前租户策略与用户因子判定一次认证是否完成。
//
// 登录、补充认证、受限绑定与授权复用都调用同一个判定，避免每个入口各自解释
// 「MFA 是否已完成」。判定需要的租户配置经同一条准入 seam 读取，错误原样上抛。
// userMFARequired 是账号级要求（User.MFARequired），由调用方从权威账号状态读取。
func (u *AuthUsecase) Decide(ctx context.Context, subject authn.Context, userMFARequired bool) (authn.Decision, error) {
	cfg, err := u.configFor(ctx)
	if err != nil {
		return authn.Decision{}, err
	}
	return u.decide(ctx, subject, userMFARequired, cfg)
}

// UserByID 读取权威账号状态（确认认证器后代际已变化，签发必须用新值）。
func (u *AuthUsecase) UserByID(ctx context.Context, id string) (*domain.User, error) {
	user, err := u.reader.GetByID(ctx, id)
	if err != nil || user == nil {
		return nil, response.NewAPIError(response.CodeStateUnavailable, "account state temporarily unavailable", nil)
	}
	return user, nil
}

// UserOrNil 读取权威账号状态：账号不存在返回 (nil, nil)，无法确认返回 503。
// 静默授权用它在「账号已删除」与「状态读不到」之间做出不同处理。
func (u *AuthUsecase) UserOrNil(ctx context.Context, id string) (*domain.User, error) {
	user, err := u.reader.GetByID(ctx, id)
	if err == nil && user != nil {
		return user, nil
	}
	if errors.Is(err, ErrUserNotFound) {
		return nil, nil
	}
	return nil, response.NewAPIError(response.CodeStateUnavailable, "account state temporarily unavailable", nil)
}

// decide 按当前策略判定本次认证是否完成。
//
// 因子可用性来自权威存储；读取失败一律上抛（503），不能猜用户有什么因子。
// 未注入 reader 时按旧语义假定「密码 + TOTP」，只为兼容旧装配。
func (u *AuthUsecase) decide(ctx context.Context, subject authn.Context, userMFARequired bool, cfg domain.TenantConfig) (authn.Decision, error) {
	factors := authn.Factors{Password: true, TOTP: true}
	if u.factors != nil {
		read, err := u.factors.Factors(ctx, subject.TenantID, subject.UserID)
		if err != nil {
			return authn.Decision{}, response.NewAPIError(response.CodeStateUnavailable,
				"authenticator state temporarily unavailable", nil)
		}
		factors = read
	}
	org, err := u.orgRequirement(ctx, subject.TenantID, subject.UserID, cfg)
	if err != nil {
		return authn.Decision{}, err
	}
	requireMFA := userMFARequired || cfg.Auth.RequireMFA || org.RequireMFA
	return authn.Evaluate(subject, authn.Requirement{RequireMFA: requireMFA, AllowedFactors: org.AllowedFactors}, factors), nil
}

// OrgRequirement 是租户与组织策略聚合后的 MFA 要求。
// 组织策略只能加强：任一组织要求 MFA 即要求，允许因子取交集。
type OrgRequirement struct {
	RequireMFA     bool
	AllowedFactors []string
}

// orgRequirement 是策略聚合的唯一实现，判定与自助绑定共用同一份结果。
// 读取失败（含交集为空的冲突）原样上抛，绝不降级为「不加强」。
func (u *AuthUsecase) orgRequirement(ctx context.Context, tenantID, userID string, cfg domain.TenantConfig) (OrgRequirement, error) {
	out := OrgRequirement{
		AllowedFactors: append([]string(nil), cfg.Auth.AllowedMFAMethods...),
	}
	if u.orgPolicies != nil {
		orgPolicy, err := u.orgPolicies.ForUser(ctx, tenantID, userID)
		if err != nil {
			if errors.Is(err, orgmfapolicy.ErrPolicyConflict) {
				return OrgRequirement{}, response.NewAPIError(response.CodeStateUnavailable,
					"organization MFA factors conflict", nil)
			}
			return OrgRequirement{}, response.NewAPIError(response.CodeStateUnavailable,
				"organization MFA policy temporarily unavailable", nil)
		}
		out.RequireMFA = orgPolicy.RequireMFA
		out.AllowedFactors = domain.IntersectAllowedFactors(out.AllowedFactors, orgPolicy.AllowedFactors)
	}
	if len(out.AllowedFactors) == 0 {
		return OrgRequirement{}, response.NewAPIError(response.CodeStateUnavailable,
			"no MFA factor is allowed by policy", nil)
	}
	return out, nil
}

// MFAPolicyFor 返回当前用户生效的 MFA 要求，供自助绑定在写因子前校验。
// ctx 必须带已准入的租户；失败一律上抛，调用方不得降级放行。
func (u *AuthUsecase) MFAPolicyFor(ctx context.Context, tenantID, userID string) (OrgRequirement, error) {
	cfg, err := u.configFor(ctx)
	if err != nil {
		return OrgRequirement{}, err
	}
	return u.orgRequirement(ctx, tenantID, userID, cfg)
}

func (u *AuthUsecase) recordFailure(ctx context.Context, key string, login domain.LoginPolicy) {
	// 锁定阈值/时长按租户 LoginPolicy 生效（此前进程级全局默认，配置 API
	// 写了却运行期不读）。RecordFailure 支持可选策略覆盖。
	_, _, _ = u.lockout.RecordFailure(ctx, key, policyFromLogin(login))
}

// policyFromLogin 把租户 LoginPolicy 转为锁定策略；未配置项回落默认基线。
func policyFromLogin(in domain.LoginPolicy) lockout.Policy {
	p := lockout.DefaultPolicy()
	if in.MaxFailures > 0 {
		p.MaxFailures = in.MaxFailures
	}
	if in.LockMinutes > 0 {
		p.LockDuration = time.Duration(in.LockMinutes) * time.Minute
	}
	if in.BackoffFactor > 0 {
		p.BackoffFactor = in.BackoffFactor
	}
	return p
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
		return nil, err // 保留基础设施错误，由 Login 映射为 503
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
	// 注册开关必须先于任何存在性探测：否则关闭注册时仍可通过响应码
	// 区分「账号已存在」与「注册被禁用」，形成枚举 oracle。
	if !cfg.Auth.AllowRegister {
		return nil, response.NewAPIError(response.CodeForbidden, "registration is disabled for this tenant", nil)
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

func tenantID(ctx context.Context) string {
	tid, _ := domain.TenantIDFromContext(ctx)
	return tid
}

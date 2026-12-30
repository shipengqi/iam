// Package usecase 实现认证核心业务：登录、注册、验证码校验、账号枚举防护。
package usecase

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/loginrisk"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/orgmfapolicy"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
	"github.com/iam-platform/iam/packages/go/platform/passwordleak"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/terms"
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

// passwordHashUpgrader 是登录路径透明升级旧密码哈希的可选写接口（不递增 credential_version）。
type passwordHashUpgrader interface {
	UpgradePasswordHash(ctx context.Context, tenantID, userID, previousHash, newHash string) error
}

// UserWriter 注册时创建用户，并在认证完成时记录最近登录时间。
type UserWriter interface {
	Create(ctx context.Context, u *domain.User) error
	RecordLogin(ctx context.Context, tenantID, userID string, at time.Time) error
}

// ErrUserNotFound 是 UserReader 表达「账号不存在」的唯一哨兵。
// 其他错误（DB 不可用等）必须原样返回，由 Login 映射为 503。
var ErrUserNotFound = errors.New("user not found")

// ErrEmailVerificationConflict 表示条件更新未命中：邮箱已改绑或已被验证。
var ErrEmailVerificationConflict = errors.New("email verification state conflict")

// dummyPasswordHash 让「用户不存在」与「密码错误」走同一条 bcrypt 路径，
// 消除以响应耗时区分账号是否存在的旁路。cost 与实际密码哈希一致（12）。
var dummyPasswordHash = mustDummyHash()

func mustDummyHash() string {
	hash, err := passwordhash.Default().Hash("iam-dummy-password-never-used")
	if err != nil {
		panic("usecase: generate dummy password hash: " + err.Error())
	}
	return hash
}

// AuthUsecase 编排登录与注册。
type AuthUsecase struct {
	completion  *authcompletion.Module
	reader      UserReader
	writer      UserWriter
	captchas    *captcha.Gate
	lockout     *lockout.Service
	risk        loginrisk.Assessor
	admission   tenantadmission.TenantAdmission
	factors     authn.FactorReader
	orgPolicies orgmfapolicy.Reader
	leakChecker domain.PasswordLeakChecker
	terms       *terms.Service
}

// Deps is the complete interface of this module. A caller that supplies Deps
// cannot omit the MFA pieces and silently fall back to "no MFA" behaviour.
// Tenant policy has one source: the Admit result from Admission.
type Deps struct {
	Reader      UserReader
	Writer      UserWriter
	Captchas    *captcha.Gate
	Lockout     *lockout.Service
	Risk        loginrisk.Assessor
	Admission   tenantadmission.TenantAdmission
	Challenges  mfachallenge.Store
	Factors     authn.FactorReader
	OrgPolicies orgmfapolicy.Reader
	LeakChecker domain.PasswordLeakChecker
	Terms       *terms.Service
}

// New constructs the module from one dependency value. Required dependencies
// are checked here, at construction, rather than discovered on a request.
func New(deps Deps) *AuthUsecase {
	if deps.Reader == nil || deps.Writer == nil || deps.Captchas == nil || deps.Lockout == nil ||
		deps.Challenges == nil || deps.Factors == nil || deps.OrgPolicies == nil {
		panic("usecase: incomplete dependencies")
	}
	leakChecker := deps.LeakChecker
	if leakChecker == nil {
		// 显式本地 seam：未配置 HIBP 时只查内置离线字典，网络失败不会伪装成未泄露。
		leakChecker = passwordleak.Offline()
	}
	termsService := deps.Terms
	if termsService == nil {
		termsService = terms.New(terms.NewMemoryStore())
	}
	risk := deps.Risk
	if risk == nil {
		// 生产装配必须注入 Redis 实现；此默认值只保留失败次数规则，供不接
		// Redis 的单元测试使用，不会引入「无证据即放行」的分支。
		risk = loginrisk.Noop{}
	}
	u := &AuthUsecase{
		reader: deps.Reader, writer: deps.Writer, captchas: deps.Captchas,
		lockout: deps.Lockout, risk: risk, admission: tenantadmission.MustAdmission(deps.Admission),
		factors:     deps.Factors,
		orgPolicies: deps.OrgPolicies, leakChecker: leakChecker, terms: termsService,
	}
	u.completion = authcompletion.New(u, deps.Challenges)
	return u
}

// Completion is the shared authenticated-evidence completion module.
func (u *AuthUsecase) Completion() *authcompletion.Module { return u.completion }

// RequireTermsAccepted 供统一认证完成模块在所有入口（Passkey、联邦、MFA 等）复核生效条款。
func (u *AuthUsecase) RequireTermsAccepted(ctx context.Context, tenantID, userID string) error {
	if u.terms == nil {
		return nil
	}
	return u.terms.RequireAccepted(ctx, tenantID, userID)
}

// admitFor 是本 module 唯一的租户准入 seam。返回的 *Admission 同时承载
// 配置与「已准入」事实：验证码校验必须拿到它（而不是裸 mode），
// 才能确保校验方式只来自权威配置。任何错误原样上抛，禁止降级。
func (u *AuthUsecase) admitFor(ctx context.Context) (*tenantadmission.Admission, error) {
	tid, _ := domain.TenantIDFromContext(ctx)
	return u.admission.Admit(ctx, tid)
}

// LoginInput 登录请求。Identifier 可为手机号、邮箱或用户名。
// LoginInput 的 captcha_* 只承载答案；请求体里的 captcha_mode 由 handler
// 接收但绝不进入领域输入，校验方式只由已准入租户配置决定。
type LoginInput struct {
	Identifier    string
	Password      string
	CaptchaID     string
	CaptchaAns    string
	CaptchaX      int
	CaptchaY      int
	CaptchaPoints []captcha.Point
	CaptchaAngle  int
	// Authorization 是原授权请求条件（SSO 关闭时完成本次授权必需）。
	// 它由服务端在 /authorize 已校验过的参数构成，不接受浏览器自造的客户端绑定。
	Authorization *authtxn.Binding
	// TermsVersionIDs 是本次登录显式勾选同意的条款版本 ID（用于条款更新后的未登录重签，
	// 避免用户因未同意条款既拿不到 SSO 会话、又无法调 /api/v1/terms/accept 而死锁）。
	TermsVersionIDs []string
}

// loginCaptchaInput 把登录请求里的答案字段收成 Gate 的 Input。
// 两个判定点（预凭据 / 凭据后 step-up）共用，重提的答案在 step-up 处同样被消费。
func loginCaptchaInput(in LoginInput) captcha.Input {
	return captcha.Input{
		ID: in.CaptchaID, Text: in.CaptchaAns, X: in.CaptchaX, Y: in.CaptchaY,
		Points: in.CaptchaPoints, Angle: in.CaptchaAngle,
	}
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
	adm, err := u.admitFor(ctx)
	if err != nil {
		return nil, err
	}
	cfg := adm.Config()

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

	// 验证码失败次数信号必须只看归一化 identifier，不能复用上面的 lockKey：
	// lockKey 在解析到用户时按 userID 归并（手机/邮箱/用户名共享），解析不到
	// 时按 identifier 计。攻击者对同一账号换标识形式各失败几次，存在时累计
	// 触发验证码、不存在时不触发，形成账号存在性 oracle。
	// riskKey 对存在与不存在的标识都用同一把 IdentifierKey，响应一致。
	riskKey := lockout.IdentifierKey(tenantID(ctx), identifier)
	riskStatus, err := u.lockout.Check(ctx, riskKey)
	if err != nil {
		return nil, err
	}

	// 预凭据风险评估：只使用与账号是否存在无关的信号。要不要挑战、要哪种，
	// 只由 captcha.Required 决定；服务端返回 CAPTCHA_REQUIRED 驱动前端渲染。
	device := sso.DeviceFromContext(ctx)
	riskSignal := loginrisk.Signal{
		TenantID: tenantID(ctx), Identifier: identifier,
		IP: device.IP, UserAgent: device.UserAgent,
		Failures: riskStatus.Failures, Threshold: cfg.Login.BehaviorCaptchaAfter,
	}
	verdict := u.risk.Assess(ctx, riskSignal)
	kinds := captcha.Required(captcha.EntryLogin, cfg, verdict)
	usedCaptcha := len(kinds) > 0
	if err := u.captchas.Require(ctx, adm, kinds, loginCaptchaInput(in)); err != nil {
		return nil, err
	}

	fail := func() error {
		// 账号锁（userID 归并）与验证码失败信号（identifier 归一）各记一次；
		// 解析不到用户时两者是同一把 key，只能记一次，否则一次失败被算两次、
		// 提前触发账号锁定，反而暴露「账号不存在」。
		if err := u.recordFailure(ctx, lockKey, identifier, cfg.Login); err != nil {
			return err
		}
		if lockKey != riskKey {
			_, _, err := u.lockout.RecordFailure(ctx, riskKey, policyFromLogin(cfg.Login))
			return err
		}
		return nil
	}
	if resolveErr != nil || user == nil {
		// 始终做一次同成本的 bcrypt 比较，避免响应时间泄露账号是否存在。
		_ = passwordhash.Default().Verify(dummyPasswordHash, in.Password)
		if err := fail(); err != nil {
			return nil, err
		}
		return nil, invalidCredentials()
	}
	if !user.CanAuthenticate() {
		// 停用/挂起/已删除账号与「账号不存在」走同成本 bcrypt 校验，
		// 避免响应耗时区分账号状态。
		_ = passwordhash.Default().Verify(dummyPasswordHash, in.Password)
		if err := fail(); err != nil {
			return nil, err
		}
		return nil, invalidCredentials()
	}
	if !passwordhash.Default().Verify(user.PasswordHash, in.Password) {
		if err := fail(); err != nil {
			return nil, err
		}
		return nil, invalidCredentials()
	}

	// 条款更新后未重新同意的用户：允许本次登录显式携带 terms_version_ids 在密码
	// 校验通过后完成同意；未覆盖全部生效版本仍拒发任何会话/Token。
	// 存储故障原样上抛（503），不能当作「已同意」。
	if len(in.TermsVersionIDs) > 0 {
		dev := sso.DeviceFromContext(ctx)
		if err := u.terms.Accept(ctx, user.TenantID, user.ID, in.TermsVersionIDs, dev.IP, dev.UserAgent); err != nil {
			return nil, err
		}
	}
	if err := u.terms.RequireAccepted(ctx, user.TenantID, user.ID); err != nil {
		return nil, err
	}

	// 凭据后 step-up：依赖账号历史的信号（新 IP + 新设备）只在密码通过后评估。
	// 命中后必须校验并消费用户重提的答案，否则重提时预凭据判定已不成立、
	// step-up 又命中同一种子，永远返回 CAPTCHA_REQUIRED（死循环）。
	// 已完成预凭据挑战的请求不再叠加第二次挑战（单请求单挑战）。
	if !usedCaptcha {
		riskSignal.UserID = user.ID
		verdict = u.risk.Assess(ctx, riskSignal)
		if err := u.captchas.Require(ctx, adm,
			captcha.Required(captcha.EntryLogin, cfg, verdict), loginCaptchaInput(in)); err != nil {
			return nil, err
		}
	}

	// 密码正确：本次认证事实只有「密码」这一条，不能据此推断 MFA 已完成。
	subject := authn.NewContext(tenantID(ctx), user.ID, user.CredentialVersion, time.Now().UTC(), authn.MethodPassword)

	// 邮箱验证是租户级的认证前置条件：策略开启且用户邮箱未验证时，
	// 密码虽正确仍不得签发任何凭据（包括 MFA 挑战），也不得提前写入 last_login_at、
	// 记入已知设备或清零锁定计数。判据与账号恢复共用 users.email_verified_at。
	if cfg.Auth.RequireVerifiedEmail && user.Email != "" && user.EmailVerifiedAt == nil {
		return &LoginResult{User: user, NeedsEmailVerification: true, Context: subject}, nil
	}

	result, err := u.completion.Finish(ctx, subject, in.Authorization)
	if err != nil {
		return nil, err
	}
	// Completion reloaded the authoritative account without upgrading evidence.
	user, subject = result.User, result.Context
	if err := u.lockout.Clear(ctx, lockKey); err != nil {
		return nil, err
	}
	// 验证码失败信号的 identifier 锁也一并清零，避免成功登录后残留计数
	// 让下一次登录误触发验证码。
	if err := u.lockout.Clear(ctx, riskKey); err != nil {
		return nil, err
	}
	rehashNeeded := needsRehash(user.PasswordHash)
	if rehashNeeded {
		if upgrader, ok := u.writer.(passwordHashUpgrader); ok {
			if upgraded, hashErr := passwordhash.Default().Hash(in.Password); hashErr == nil {
				if upErr := upgrader.UpgradePasswordHash(ctx, user.TenantID, user.ID, user.PasswordHash, upgraded); upErr != nil {
					slog.Warn("transparent password rehash failed", "tenant", user.TenantID, "user", user.ID, "error", upErr)
				} else {
					user.PasswordHash = upgraded
					rehashNeeded = false
				}
			}
		}
	}
	return &LoginResult{User: user, NeedsRehash: rehashNeeded,
		NeedsEmailVerification: false, Context: subject}, nil
}

// Decide 按当前租户策略与用户因子判定一次认证是否完成。
//
// 登录、补充认证、受限绑定与授权复用都调用同一个判定，避免每个入口各自解释
// 「MFA 是否已完成」。判定需要的租户配置经同一条准入 seam 读取，错误原样上抛。
// userMFARequired 是账号级要求（User.MFARequired），由调用方从权威账号状态读取。
func (u *AuthUsecase) Decide(ctx context.Context, subject authn.Context, userMFARequired bool) (authn.Decision, error) {
	adm, err := u.admitFor(ctx)
	if err != nil {
		return authn.Decision{}, err
	}
	cfg := adm.Config()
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

// RecordLoginOnComplete 记录一次已完成认证的最近登录时间。
// userID/auth_time 由认证完成模块从权威账号 reload 与证据时间给出；
// 目标租户只从 ctx 读取，写入端也只按 ctx 注入的租户定位行。
func (u *AuthUsecase) RecordLoginOnComplete(ctx context.Context, userID string, at time.Time) error {
	if err := u.writer.RecordLogin(ctx, tenantID(ctx), userID, at); err != nil {
		return err
	}
	device := sso.DeviceFromContext(ctx)
	// 风险事实只是给下一次登录提供辅助信号，写失败不能让本次认证失败。
	if err := u.risk.RecordSuccess(ctx, tenantID(ctx), userID, device.IP, device.UserAgent); err != nil {
		slog.Warn("loginrisk: record success failed", "error", err)
	}
	return nil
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
func (u *AuthUsecase) decide(ctx context.Context, subject authn.Context, userMFARequired bool, cfg domain.TenantConfig) (authn.Decision, error) {
	factors, err := u.factors.Factors(ctx, subject.TenantID, subject.UserID)
	if err != nil {
		return authn.Decision{}, response.NewAPIError(response.CodeStateUnavailable,
			"authenticator state temporarily unavailable", nil)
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
	if len(out.AllowedFactors) == 0 {
		return OrgRequirement{}, response.NewAPIError(response.CodeStateUnavailable,
			"no MFA factor is allowed by policy", nil)
	}
	return out, nil
}

// MFAPolicyFor 返回当前用户生效的 MFA 要求，供自助绑定在写因子前校验。
// ctx 必须带已准入的租户；失败一律上抛，调用方不得降级放行。
func (u *AuthUsecase) MFAPolicyFor(ctx context.Context, tenantID, userID string) (OrgRequirement, error) {
	adm, err := u.admitFor(ctx)
	if err != nil {
		return OrgRequirement{}, err
	}
	cfg := adm.Config()
	return u.orgRequirement(ctx, tenantID, userID, cfg)
}

// AllowedFactors implements authcompletion.Authority so every authenticator
// enrollment surface (TOTP and WebAuthn) enforces the same tenant+org policy.
func (u *AuthUsecase) AllowedFactors(ctx context.Context, tenantID, userID string) ([]string, error) {
	policy, err := u.MFAPolicyFor(ctx, tenantID, userID)
	if err != nil {
		return nil, err
	}
	return policy.AllowedFactors, nil
}

func (u *AuthUsecase) recordFailure(ctx context.Context, key, identifier string, login domain.LoginPolicy) error {
	// 锁定阈值/时长按租户 LoginPolicy 生效。策略是 RecordFailure 的必需值；
	// 存储故障按 503 上抛，不能静默停止计数。
	_, _, err := u.lockout.RecordFailure(ctx, key, policyFromLogin(login))
	if err != nil {
		return err
	}
	device := sso.DeviceFromContext(ctx)
	// 辅助信号写失败只少一条证据，不能把「密码错误」变成 500，也不能让
	// 已经推进的锁定计数被误判为失败；核心锁定计数的错误仍在上面上抛。
	if err := u.risk.RecordFailure(ctx, tenantID(ctx), device.IP, identifier); err != nil {
		slog.Warn("loginrisk: record failure failed", "error", err)
	}
	return nil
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
	return !passwordhash.Default().IsCurrent(hash)
}

type RegisterInput struct {
	Phone           string
	Email           string
	Password        string
	DisplayName     string
	TermsVersionIDs []string
	TermsIP         string
	TermsUserAgent  string
	Captcha         captcha.Input
}

// Register 注册新用户。人机校验在存在性探测之前完成，属于不可关闭的高风险入口。
func (u *AuthUsecase) Register(ctx context.Context, in RegisterInput) (*domain.User, error) {
	phone := strings.TrimSpace(in.Phone)
	email := strings.ToLower(strings.TrimSpace(in.Email))
	if phone == "" && email == "" {
		return nil, response.NewAPIError(response.CodeValidation, "phone or email is required", nil)
	}
	// 租户准入前置：跨区/状态不可用立即拒绝，不做任何用户存在性探测。
	adm, err := u.admitFor(ctx)
	if err != nil {
		return nil, err
	}
	cfg := adm.Config()
	// 注册开关必须先于任何存在性探测：否则关闭注册时仍可通过响应码
	// 区分「账号已存在」与「注册被禁用」，形成枚举 oracle。
	if !cfg.Auth.AllowRegister {
		return nil, response.NewAPIError(response.CodeForbidden, "registration is disabled for this tenant", nil)
	}
	if err := u.captchas.Require(ctx, adm,
		captcha.Required(captcha.EntryRegister, cfg, loginrisk.Verdict{}), in.Captcha); err != nil {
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
	// 注册必须一次性同意当前全部生效版本；版本 ID 无效或缺项都在建号前拒绝。
	if _, err := u.terms.ValidateVersions(ctx, tenantID(ctx), in.TermsVersionIDs); err != nil {
		return nil, err
	}
	if err := u.terms.ValidateAll(ctx, tenantID(ctx), in.TermsVersionIDs); err != nil {
		return nil, err
	}
	if err := ValidatePasswordWithChecker(ctx, in.Password, cfg.Password, u.leakChecker); err != nil {
		return nil, err
	}
	hash, err := passwordhash.Default().Hash(in.Password)
	if err != nil {
		return nil, err
	}
	username, err := u.registrationUsername(ctx, phone, email)
	if err != nil {
		return nil, err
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
	// 同意记录写失败不回滚已创建账号，但请求返回失败；用户在接受端点补齐后
	// 才能登录，避免「账号已建但同意缺失」的静默放行。
	if err := u.terms.Accept(ctx, user.TenantID, user.ID, in.TermsVersionIDs, in.TermsIP, in.TermsUserAgent); err != nil {
		return nil, err
	}
	return user, nil
}

func tenantID(ctx context.Context) string {
	tid, _ := domain.TenantIDFromContext(ctx)
	return tid
}

const (
	// maxUsernameRunes 与 users.username 列宽（VARCHAR(64)）一致，按字符计。
	maxUsernameRunes = 64
	// usernameAttempts 限制冲突后的重试次数：用户名冲突不是可无限重试的条件。
	usernameAttempts = 5
)

// registrationUsername 生成本次注册使用的 username，并保证租户内唯一。
//
// 邮箱注册用完整规范化邮箱作 username：旧实现只取 @ 前的本地部分，
// alice@a.com 与 alice@b.com 会撞上 idx_users_tenant_username，注册以 500 收场。
// 已被占用时追加随机后缀而不是报错：注册对「标识是否已存在」已经有统一的
// 枚举防护，不能因为一个内部键冲突再开一条可区分的响应。
func (u *AuthUsecase) registrationUsername(ctx context.Context, phone, email string) (string, error) {
	base := phone
	if base == "" {
		base = email
	}
	candidate := truncateUsername(base, "")
	for attempt := 0; attempt < usernameAttempts; attempt++ {
		taken, err := u.usernameTaken(ctx, candidate)
		if err != nil {
			return "", err
		}
		if !taken {
			return candidate, nil
		}
		suffix, err := randomUsernameSuffix()
		if err != nil {
			return "", err
		}
		candidate = truncateUsername(base, suffix)
	}
	return "", response.NewAPIError(response.CodeStateUnavailable,
		"unable to allocate a unique username", nil)
}

// usernameTaken 只有「确实存在」才返回 true。读取失败原样上抛：
// 不能把存储不可用当成「未占用」，那会把冲突推迟到写入时变成 500。
func (u *AuthUsecase) usernameTaken(ctx context.Context, candidate string) (bool, error) {
	_, err := u.reader.GetByUsername(ctx, candidate)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, ErrUserNotFound):
		return false, nil
	default:
		return false, err
	}
}

// truncateUsername 在列宽内保留 base，并留出 suffix 的位置。
func truncateUsername(base, suffix string) string {
	runes := []rune(base)
	limit := maxUsernameRunes - len(suffix)
	if limit < 0 {
		limit = 0
	}
	if len(runes) > limit {
		runes = runes[:limit]
	}
	return string(runes) + suffix
}

func randomUsernameSuffix() (string, error) {
	buf := make([]byte, 4)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "_" + hex.EncodeToString(buf), nil
}

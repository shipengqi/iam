package service

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/membership"
	"github.com/iam-platform/iam/packages/go/platform/passwordhistory"
	"github.com/iam-platform/iam/packages/go/platform/passwordleak"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"gorm.io/gorm"
)

// mapNotFound 只把仓储的 NotFound 映射为 404；数据库故障等其他错误必须原样上抛，
// 否则会被当作「查无此人」继续写入组织绑定或返回空结果。
func mapNotFound(err error, message string) error {
	if errors.Is(err, repository.ErrNotFound) || errors.Is(err, gorm.ErrRecordNotFound) {
		apiErr := response.NewAPIError(response.CodeNotFound, message, nil)
		apiErr.Cause = err
		return apiErr
	}
	return err
}

func mapConflict(err error, message string) error {
	if errors.Is(err, repository.ErrDuplicateCode) {
		apiErr := response.NewAPIError(response.CodeConflict, message, nil)
		apiErr.Cause = err
		return apiErr
	}
	return err
}

// UserService handles the shared User Account and Organization Membership
// write intents. The module owns a UserAccount write module and the
// authoritative assignment scope; neither is optional at construction.
type UserService struct {
	lockoutReader   UserLockoutReader
	verification    EmailVerificationRequester
	repo            repository.UserRepository
	orgRepo         repository.OrgRepository
	policies        TenantConfigReader
	account         *UserAccount
	scopes          ScopeResolver
	members         repository.MemberRepository
	leakChecker     domain.PasswordLeakChecker
	passwordHistory *passwordhistory.Service
	recorder        AuditRecorder
}

// UserServiceDeps is the complete construction interface. A missing adapter
// is a composition error; no method invents a default or degrades silently.
type UserServiceDeps struct {
	Repo            repository.UserRepository
	OrgRepo         repository.OrgRepository
	Policies        TenantConfigReader
	LockoutReader   UserLockoutReader
	Verification    EmailVerificationRequester
	Revocation      platformcred.SubjectRevocation
	Publisher       EventPublisher
	Reporter        EventReporter
	AssignmentScope ScopeResolver
	Members         repository.MemberRepository
	LockoutClearer  LockoutClearer
	Transaction     TransactionRunner
	LeakChecker     domain.PasswordLeakChecker
	PasswordHistory *passwordhistory.Service
	Recorder        AuditRecorder
}

// LockoutClearer 清除 auth-service 持有的真实失败计数（Redis）。
// admin 侧 users.failed_count / locked_until 只是展示字段，不清这里就不算解锁。
type LockoutClearer interface {
	Clear(ctx context.Context, tenantID, userID string) error
}

// EventPublisher 用于发布用户变更事件（停用/删除/改绑时通知各实例清会话）。
type EventPublisher interface {
	PublishUserChanged(ctx context.Context, tenantID, userID string, action string) error
}

// EventReporter 记录「非关键步骤」——事件投递——的失败。
// 与 credentialrevocation.Reporter 同形：写库已提交，投递失败不能回滚，
// 因此不向上抛错，但必须留痕，禁止 `_ =` 静默吞掉。
type EventReporter interface {
	Degraded(ctx context.Context, tenantID, userID, action string, err error)
}

// SlogEventReporter 是默认 Reporter：结构化日志告警，供运维按 user/action 定位。
type SlogEventReporter struct{}

func (SlogEventReporter) Degraded(_ context.Context, tenantID, userID, action string, err error) {
	slog.Warn("publish user changed event failed",
		"error", err, "tenant", tenantID, "user", userID, "action", action)
}

func defaultLeakChecker(checker domain.PasswordLeakChecker) domain.PasswordLeakChecker {
	if checker != nil {
		return checker
	}
	return passwordleak.Offline()
}

func defaultPasswordHistory(service *passwordhistory.Service) *passwordhistory.Service {
	if service != nil {
		return service
	}
	return passwordhistory.New(passwordhistory.NewMemoryStore())
}

func NewUserService(deps UserServiceDeps) *UserService {
	if deps.Repo == nil || deps.OrgRepo == nil || deps.Policies == nil ||
		deps.LockoutReader == nil || deps.Verification == nil ||
		deps.AssignmentScope == nil || deps.Members == nil || deps.Recorder == nil {
		panic("service: incomplete UserService dependencies")
	}
	return &UserService{
		repo: deps.Repo, orgRepo: deps.OrgRepo, policies: deps.Policies,
		lockoutReader: deps.LockoutReader, verification: deps.Verification,
		scopes: deps.AssignmentScope, members: deps.Members,
		recorder: deps.Recorder,
		// nil 是显式的「仅离线字典」测试/本地 seam；生产装配注入 HIBP checker。
		leakChecker:     defaultLeakChecker(deps.LeakChecker),
		passwordHistory: defaultPasswordHistory(deps.PasswordHistory),
		account: NewUserAccount(UserAccountDeps{
			Repo: deps.Repo, Revocation: deps.Revocation, Publisher: deps.Publisher,
			Reporter: deps.Reporter, Clearer: deps.LockoutClearer, Transaction: deps.Transaction,
		}),
	}
}

// 共享账号写入口使用的语义权限坐标（admincontract 路由 ID）。它与 authorize
// 中间件读取的是同一份声明：HTTP 模板只是传输，改路由不得移动权限坐标。
const (
	routeUpdateUser         = "updateUser"
	routeSetUserStatus      = "setUserStatus"
	routeUnlockUser         = "unlockUser"
	routeDeleteUser         = "deleteUser"
	routeChangeUserPassword = "changeUserPassword"
	routeResetUserPassword  = "resetUserPassword"
	routeBindUserPhone      = "bindUserPhone"
	routeBindUserEmail      = "bindUserEmail"
	routeLogoutAllUser      = "logoutAllUser"
	routeResendEmailVerify  = "resendUserEmailVerification"
	routeMarkEmailVerified  = "markUserEmailVerified"
	routeGetUserOrgs        = "getUserOrgs"
)

// accountAuthority is the single gate for writes that change an existing
// shared User Account. The account is a tenant-level object: its credentials,
// status and lifecycle are inherited by every organization the account
// belongs to, so organization management scope — even over an organization
// the target is a member of — cannot authorize them. Without this gate any
// branch administrator could reset the password, rebind the identifiers,
// suspend, force-logout or delete an account that also holds authority
// elsewhere in the tenant.
//
// The judgement uses the declared semantic coordinate of routeID, never the
// HTTP template, so it cannot drift from the authorize middleware. The check
// runs before the target is loaded: an unauthorized caller learns nothing
// about whether the id exists.
func (s *UserService) accountAuthority(ctx context.Context, routeID string) error {
	return datascope.NewGate(s.scopes).RequireTenantWide(ctx, routeID,
		"shared account management requires tenant-level authority")
}

// assignmentScope requires tenant-level assignment authority. Organization
// management scope, even when it covers the target org, is not sufficient:
// adding or replacing relationships changes the shared account's visibility.
// routeID supplies the declared semantic permission coordinate.
func (s *UserService) assignmentScope(ctx context.Context, routeID string) (datascope.Scope, error) {
	scope, err := datascope.NewGate(s.scopes).ResolveRoute(ctx, routeID)
	if err != nil {
		return datascope.Scope{}, err
	}
	if !scope.TenantWide {
		return datascope.Scope{}, forbidden("member assignment requires tenant-level authority")
	}
	return scope, nil
}

// LogoutAll 是管理员显式账号级下线：只由 Target=account 决定范围，
// 不因为传入 userID 就把它包装成会话/单 Token 撤销。
// 撤销在 auth-service 权威提交后记录审计事实；审计写入失败返回 503，
// 不把未留痕的敏感操作当作完整成功。
func (s *UserService) LogoutAll(ctx context.Context, id string) error {
	if err := s.accountAuthority(ctx, routeLogoutAllUser); err != nil {
		return err
	}
	u, err := s.repo.GetByID(ctx, id)
	if errors.Is(err, repository.ErrNotFound) {
		return response.NewAPIError(response.CodeNotFound, "user not found", nil)
	}
	if err != nil {
		return err
	}
	if err := s.account.Revoke(ctx, u, platformcred.ReasonLogoutAll); err != nil {
		return err
	}
	if err := s.recorder.Record(ctx, "user.logout_all", []string{u.ID}, func(context.Context) error { return nil }); err != nil {
		apiErr := response.NewAPIError(response.CodeStateUnavailable, "logout_all audit record failed", nil)
		apiErr.Cause = err
		return apiErr
	}
	return nil
}

var phoneRe = regexp.MustCompile(`^\+?[0-9]{7,20}$`)

// Create 管理员创建用户。手机号与邮箱至少提供一个，均做格式与唯一性校验。
func (s *UserService) Create(ctx context.Context, in UserCreateInput) (*domain.User, error) {
	// 建号与成员分配分别授权：请求带组织时，两种权限必须同时成立。
	if len(in.OrgIDs) > 0 {
		if _, err := s.assignmentScope(ctx, AssignRoute); err != nil {
			return nil, err
		}
	}
	phone := strings.TrimSpace(in.Phone)
	email := strings.ToLower(strings.TrimSpace(in.Email))
	username := strings.TrimSpace(in.Username)

	if phone == "" && email == "" && !(in.AllowUsernameOnly && username != "") {
		return nil, response.NewAPIError(response.CodeValidation, "phone or email is required", nil)
	}
	if phone != "" && !phoneRe.MatchString(phone) {
		return nil, response.NewAPIError(response.CodeValidation, "invalid phone format", nil)
	}
	if email != "" {
		if _, err := mail.ParseAddress(email); err != nil {
			return nil, response.NewAPIError(response.CodeValidation, "invalid email format", nil)
		}
	}
	if username == "" {
		username = phone
		if username == "" {
			username = strings.Split(email, "@")[0]
		}
	}

	// 有 Idempotency-Key 时先让 UoW 操作收据判定重放/冲突：
	// 预检查看到的“已存在”可能正是同一次已提交请求，不能先把它变成 409。
	retry := uow.OperationID(ctx) != ""
	if !retry {
		// 唯一性预检查（数据库唯一索引为最终防线）。空标识不查询——
		// 迁移 000015 明确排除空值，业务层不能再把空串当作已占用标识。
		if phone != "" {
			if exists, err := s.repo.ExistsByPhone(ctx, phone); err != nil {
				return nil, err
			} else if exists {
				return nil, response.NewAPIError(response.CodeConflict, "phone already exists", nil)
			}
		}
		if email != "" {
			if exists, err := s.repo.ExistsByEmail(ctx, email); err != nil {
				return nil, err
			} else if exists {
				return nil, response.NewAPIError(response.CodeConflict, "email already exists", nil)
			}
		}
		if exists, err := s.repo.ExistsByUsername(ctx, username); err != nil {
			return nil, err
		} else if exists {
			return nil, response.NewAPIError(response.CodeConflict, "username already exists", nil)
		}
	}

	// 初始组织关系作为同一意图的一部分交给仓储事务，不在此处拆分写。
	seenOrg := map[string]bool{}
	bindings := make([]domain.UserOrg, 0, len(in.OrgIDs))
	for i, orgID := range in.OrgIDs {
		if strings.TrimSpace(orgID) == "" || seenOrg[orgID] {
			return nil, response.NewAPIError(response.CodeValidation, "duplicate or empty org_id", nil)
		}
		seenOrg[orgID] = true
		// 早期失败给调用方稳定的 404；仓储在事务内还会再次核对，
		// 防止校验与提交之间组织被删除/移出租户。重放请求必须先看收据，
		// 不能因为后来组织被删而把已提交结果改判为 404。
		if !retry {
			if _, err := s.orgRepo.GetByID(ctx, orgID); err != nil {
				if errors.Is(err, repository.ErrNotFound) {
					return nil, response.NewAPIError(response.CodeNotFound, "org not found: "+orgID, nil)
				}
				return nil, err
			}
		}
		bindings = append(bindings, domain.UserOrg{OrgID: orgID, IsPrimary: i == 0})
	}

	if _, err := s.validatePassword(ctx, in.Password); err != nil {
		return nil, err
	}
	hash, err := HashPassword(in.Password)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return nil, err
	}
	status := domain.AccountActive
	if in.Status == domain.AccountSuspended {
		status = domain.AccountSuspended
	}
	u := &domain.User{
		ID:                newID("u"),
		TenantID:          tenantID,
		Username:          username,
		Phone:             phone,
		Email:             email,
		PasswordHash:      hash,
		DisplayName:       strings.TrimSpace(in.DisplayName),
		AvatarURL:         strings.TrimSpace(in.AvatarURL),
		Title:             strings.TrimSpace(in.Title),
		UserType:          strings.TrimSpace(in.UserType),
		PreferredLanguage: strings.TrimSpace(in.PreferredLanguage),
		Locale:            strings.TrimSpace(in.Locale),
		Timezone:          strings.TrimSpace(in.Timezone),
		Status:            status,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if u.DisplayName == "" {
		u.DisplayName = username
	}
	// 操作收据的输入只描述意图，绝不携带密码/哈希等秘密。
	input, err := json.Marshal(struct {
		Phone    string   `json:"phone"`
		Email    string   `json:"email"`
		Username string   `json:"username"`
		OrgIDs   []string `json:"org_ids,omitempty"`
	}{phone, email, username, in.OrgIDs})
	if err != nil {
		return nil, err
	}
	created, err := s.repo.CreateWithOrgs(ctx, u, bindings, input)
	if err != nil {
		switch {
		case errors.Is(err, repository.ErrDuplicateCode):
			return nil, response.NewAPIError(response.CodeConflict, "user identifier already exists", nil)
		case errors.Is(err, gorm.ErrRecordNotFound), errors.Is(err, repository.ErrNotFound):
			return nil, response.NewAPIError(response.CodeNotFound, "org not found", nil)
		case errors.Is(err, uow.ErrOperationConflict):
			apiErr := response.NewAPIError(response.CodeConflict, "same operation id with different input", nil)
			apiErr.Cause = err // 保留哨兵，调用方可 errors.Is 判定
			return nil, apiErr
		default:
			return nil, err
		}
	}
	return created, nil
}

// CreateWith 把建号与一个依赖写（SCIM 供给的 ext 行）放进同一个事务。
//
// 分开提交时，ext 写失败会留下「账号已存在、供给元数据缺失」的半成品，
// 重放还会因为唯一性冲突永远补不上（ADMIN-19）。事务由 UserAccount 的
// TransactionRunner 提供，仓储内部的 UoW 以 savepoint 汇入同一事务。
func (s *UserService) CreateWith(ctx context.Context, in UserCreateInput,
	withinTx func(context.Context, *domain.User) error) (*domain.User, error) {
	var created *domain.User
	err := s.account.tx.Within(ctx, func(txctx context.Context) error {
		u, err := s.Create(txctx, in)
		if err != nil {
			return err
		}
		created = u
		if withinTx == nil {
			return nil
		}
		return withinTx(txctx, u)
	})
	if err != nil {
		return nil, err
	}
	return created, nil
}

// Get / List 用户查询。
func (s *UserService) Get(ctx context.Context, id string) (*domain.User, error) {
	if strings.TrimSpace(id) == "" {
		return nil, response.NewAPIError(response.CodeValidation, "id is required", nil)
	}
	u, err := s.repo.GetByID(ctx, id)
	if err != nil {
		return nil, mapNotFound(err, "user not found")
	}
	return u, nil
}

func (s *UserService) List(ctx context.Context, offset, limit int) ([]domain.User, error) {
	page, err := NormalizePagination(offset, limit, PageMax)
	if err != nil {
		return nil, err
	}
	return s.repo.List(ctx, page.Offset, page.Limit)
}

func (s *UserService) ListByOrg(ctx context.Context, orgID string, offset, limit int) ([]domain.User, error) {
	if strings.TrimSpace(orgID) == "" {
		return nil, response.NewAPIError(response.CodeValidation, "org_id is required", nil)
	}
	if _, err := s.orgRepo.GetByID(ctx, orgID); err != nil {
		return nil, mapNotFound(err, "org not found")
	}
	return s.repo.ListByOrg(ctx, orgID, offset, limit)
}

// Update 更新用户基础字段（不含凭据与状态）。
func (s *UserService) Update(ctx context.Context, id string, in UserUpdateInput) (*domain.User, error) {
	if err := s.accountAuthority(ctx, routeUpdateUser); err != nil {
		return nil, err
	}
	return s.account.Apply(ctx, id, AccountChange{
		Action: "user.update",
		Prepare: func(_ context.Context, u *domain.User) (bool, error) {
			if in.DisplayName != nil {
				name := strings.TrimSpace(*in.DisplayName)
				if name == "" {
					return false, response.NewAPIError(response.CodeValidation, "display_name cannot be empty", nil)
				}
				u.DisplayName = name
			}
			if in.AvatarURL != nil {
				u.AvatarURL = strings.TrimSpace(*in.AvatarURL)
			}
			if in.Title != nil {
				u.Title = strings.TrimSpace(*in.Title)
			}
			if in.UserType != nil {
				u.UserType = strings.TrimSpace(*in.UserType)
			}
			if in.PreferredLanguage != nil {
				u.PreferredLanguage = strings.TrimSpace(*in.PreferredLanguage)
			}
			if in.Locale != nil {
				u.Locale = strings.TrimSpace(*in.Locale)
			}
			if in.Timezone != nil {
				u.Timezone = strings.TrimSpace(*in.Timezone)
			}
			return false, nil
		},
	})
}

// Touch 仅推进用户版本与更新时间。供 SCIM PATCH 修改 externalId 等扩展属性
// 时使用：这类变更不经过 Update/Bind* 等写方法，但必须推进 users.version，
// 才能让 SCIM 的 If-Match 与管理端写路径看到同一条 ETag。
// 权威只来自 SCIM 供给通道，管理面不得调用。
func (s *UserService) Touch(ctx context.Context, id string) (*domain.User, error) {
	return s.account.Apply(ctx, id, AccountChange{Action: "user.touch"})
}

// SetStatus 启用/停用用户；停用时发布事件使各实例撤销其会话。
func (s *UserService) SetStatus(ctx context.Context, id, status string) (*domain.User, error) {
	if status != domain.AccountActive && status != domain.AccountSuspended {
		return nil, response.NewAPIError(response.CodeValidation, "invalid status", nil)
	}
	if err := s.accountAuthority(ctx, routeSetUserStatus); err != nil {
		return nil, err
	}
	change := AccountChange{
		Action: "user.activated",
		Prepare: func(_ context.Context, u *domain.User) (bool, error) {
			u.Status = status
			return false, nil
		},
	}
	if status == "suspended" {
		change.Action = "user.suspended"
		change.Revoke = platformcred.ReasonDisabled
		change.Event = "suspended"
	}
	return s.account.Apply(ctx, id, change)
}

// Unlock 清除失败计数与锁定时间（管理员解锁）。
func (s *UserService) Unlock(ctx context.Context, id string) (*domain.User, error) {
	if err := s.accountAuthority(ctx, routeUnlockUser); err != nil {
		return nil, err
	}
	return s.account.Apply(ctx, id, AccountChange{
		Action: "user.unlocked",
		Prepare: func(_ context.Context, u *domain.User) (bool, error) {
			u.FailedCount = 0
			u.LockedUntil = nil
			return false, nil
		},
		AfterWrite: func(ctx context.Context, u *domain.User) error {
			// 真实计数在 auth-service 的 Redis 里；只清 DB 列是假解锁。
			// 清失败返回 503 让管理员重试，绝不报告成功（幂等，重试安全）。
			if err := s.account.ClearLockout(ctx, u); err != nil {
				slog.Warn("unlock: lockout clear failed", "error", err, "tenant", u.TenantID, "user", u.ID)
				return response.NewAPIError(response.CodeStateUnavailable, "unlock failed: lockout not cleared", nil)
			}
			return nil
		},
	})
}

// Delete 软删除用户并发布事件。
func (s *UserService) Delete(ctx context.Context, id string) error {
	if err := s.accountAuthority(ctx, routeDeleteUser); err != nil {
		return err
	}
	return s.account.Remove(ctx, id)
}

// ChangePassword 修改密码：校验旧密码、强度策略，成功后发布事件（强制下线）。
func (s *UserService) ChangePassword(ctx context.Context, id, oldPassword, newPassword string) error {
	if err := s.accountAuthority(ctx, routeChangeUserPassword); err != nil {
		return err
	}
	var previousHash, tenantID, userID string
	var historyCount int
	_, err := s.account.Apply(ctx, id, AccountChange{
		Action: "user.password_changed",
		Revoke: platformcred.ReasonPasswordChanged,
		Event:  "password_changed",
		Prepare: func(_ context.Context, u *domain.User) (bool, error) {
			if !VerifyPassword(oldPassword, u.PasswordHash) {
				return false, response.NewAPIError(response.CodeValidation, "old password is incorrect", nil)
			}
			count, err := s.validatePassword(ctx, newPassword)
			if err != nil {
				return false, err
			}
			if err := s.passwordHistory.RejectReuse(ctx, u.TenantID, u.ID, u.PasswordHash, newPassword, count); err != nil {
				return false, err
			}
			hash, err := HashPassword(newPassword)
			if err != nil {
				return false, err
			}
			previousHash, historyCount = u.PasswordHash, count
			tenantID, userID = u.TenantID, u.ID
			u.PasswordHash = hash
			return false, nil
		},
		WithinTx: func(txctx context.Context) error {
			return s.passwordHistory.Record(txctx, tenantID, userID, previousHash, historyCount)
		},
	})
	return err
}

// ResetPassword 是管理通道（SCIM/管理员）改密，不校验旧密码。
// 管理面调用必须先取得租户级权威：改密等同于接管该共享账号。
func (s *UserService) ResetPassword(ctx context.Context, id, newPassword string) error {
	if err := s.accountAuthority(ctx, routeResetUserPassword); err != nil {
		return err
	}
	var previousHash, tenantID, userID string
	var historyCount int
	_, err := s.account.Apply(ctx, id, AccountChange{
		Action: "user.password_reset",
		Revoke: platformcred.ReasonPasswordReset,
		Event:  "password_reset",
		Prepare: func(_ context.Context, u *domain.User) (bool, error) {
			count, err := s.validatePassword(ctx, newPassword)
			if err != nil {
				return false, err
			}
			if err := s.passwordHistory.RejectReuse(ctx, u.TenantID, u.ID, u.PasswordHash, newPassword, count); err != nil {
				return false, err
			}
			hash, err := HashPassword(newPassword)
			if err != nil {
				return false, err
			}
			previousHash, historyCount = u.PasswordHash, count
			tenantID, userID = u.TenantID, u.ID
			u.PasswordHash = hash
			return false, nil
		},
		WithinTx: func(txctx context.Context) error {
			return s.passwordHistory.Record(txctx, tenantID, userID, previousHash, historyCount)
		},
	})
	return err
}

// 标识（手机号/邮箱）属于登录凭据的一部分：改绑必须撤销既有会话，
// 否则旧设备仍可用旧标识对应的令牌继续访问。
const (
	ReasonPhoneChanged platformcred.Reason = "phone_changed"
	ReasonEmailChanged platformcred.Reason = "email_changed"
)

// BindPhone / BindEmail 改绑标识。调用方（Handler）应先完成验证码校验。
func (s *UserService) BindPhone(ctx context.Context, id, phone string) (*domain.User, error) {
	phone = strings.TrimSpace(phone)
	if !phoneRe.MatchString(phone) {
		return nil, response.NewAPIError(response.CodeValidation, "invalid phone format", nil)
	}
	if err := s.accountAuthority(ctx, routeBindUserPhone); err != nil {
		return nil, err
	}
	return s.account.Apply(ctx, id, AccountChange{
		Action: "user.phone_changed",
		Revoke: ReasonPhoneChanged,
		Event:  "phone_changed",
		Prepare: func(_ context.Context, u *domain.User) (bool, error) {
			if u.Phone == phone {
				return true, nil
			}
			exists, err := s.repo.ExistsByPhone(ctx, phone)
			if err != nil {
				return false, err
			}
			if exists {
				return false, response.NewAPIError(response.CodeConflict, "phone already exists", nil)
			}
			u.Phone = phone
			// 新号码尚未验证：清空验证时间，避免改绑后直接继承已验证状态。
			u.PhoneVerifiedAt = nil
			return false, nil
		},
	})
}

func (s *UserService) BindEmail(ctx context.Context, id, email string) (*domain.User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if _, err := mail.ParseAddress(email); err != nil {
		return nil, response.NewAPIError(response.CodeValidation, "invalid email format", nil)
	}
	if err := s.accountAuthority(ctx, routeBindUserEmail); err != nil {
		return nil, err
	}
	return s.account.Apply(ctx, id, AccountChange{
		Action: "user.email_changed",
		Revoke: ReasonEmailChanged,
		Event:  "email_changed",
		Prepare: func(_ context.Context, u *domain.User) (bool, error) {
			if u.Email == email {
				return true, nil
			}
			exists, err := s.repo.ExistsByEmail(ctx, email)
			if err != nil {
				return false, err
			}
			if exists {
				return false, response.NewAPIError(response.CodeConflict, "email already exists", nil)
			}
			u.Email = email
			// 新邮箱尚未验证：必须清空验证时间，否则改绑后可直接接管找回链路。
			// 这与 accountrecovery.recoverableEmail 的唯一判据保持一致。
			u.EmailVerifiedAt = nil
			return false, nil
		},
	})
}

// ClearPhone / ClearEmail 供 SCIM PUT/PATCH 的 remove 语义使用：
// 清空登录标识同样经过规范化、唯一性与撤销，不允许调用方直接写库。
// 权威来自 SCIM 供给通道的租户级 Bearer Token（见 scim.Router.authenticate），
// 不是 RBAC 主体；管理面 HTTP 端点不得调用本方法，否则会绕过 accountAuthority。
func (s *UserService) ClearPhone(ctx context.Context, id string) (*domain.User, error) {
	return s.account.Apply(ctx, id, AccountChange{
		Action: "user.phone_changed",
		Revoke: ReasonPhoneChanged,
		Event:  "phone_changed",
		Prepare: func(_ context.Context, u *domain.User) (bool, error) {
			if u.Phone == "" && u.PhoneVerifiedAt == nil {
				return true, nil
			}
			u.Phone = ""
			u.PhoneVerifiedAt = nil
			return false, nil
		},
	})
}

func (s *UserService) ClearEmail(ctx context.Context, id string) (*domain.User, error) {
	return s.account.Apply(ctx, id, AccountChange{
		Action: "user.email_changed",
		Revoke: ReasonEmailChanged,
		Event:  "email_changed",
		Prepare: func(_ context.Context, u *domain.User) (bool, error) {
			if u.Email == "" && u.EmailVerifiedAt == nil {
				return true, nil
			}
			u.Email = ""
			u.EmailVerifiedAt = nil
			return false, nil
		},
	})
}

// SetUsername 供 SCIM 改 userName：补齐 trim、非空与唯一性校验。
// 与 ClearPhone 相同，权威只来自 SCIM 供给通道，管理面不得调用。
func (s *UserService) SetUsername(ctx context.Context, id, username string) (*domain.User, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return nil, response.NewAPIError(response.CodeValidation, "username cannot be empty", nil)
	}
	return s.account.Apply(ctx, id, AccountChange{
		Action: "user.username_changed",
		Event:  "username_changed",
		Prepare: func(_ context.Context, u *domain.User) (bool, error) {
			if u.Username == username {
				return true, nil
			}
			if exists, err := s.repo.ExistsByUsername(ctx, username); err != nil {
				return false, err
			} else if exists {
				return false, response.NewAPIError(response.CodeConflict, "username already exists", nil)
			}
			u.Username = username
			return false, nil
		},
	})
}

// SetOrgs 全量替换用户组织关联，只允许租户级分配权限执行。
func (s *UserService) SetOrgs(ctx context.Context, id string, orgIDs []string) ([]domain.UserOrg, error) {
	if _, err := s.assignmentScope(ctx, ReplaceOrgsRoute); err != nil {
		return nil, err
	}
	return s.assignOrgs(ctx, id, orgIDs)
}

// AddMembership 只新增一个组织关系：保留其他组织、授权与共享凭据。
// 已存在有效关系时幂等返回；暂停关系不会被隐式恢复。
func (s *UserService) AddMembership(ctx context.Context, userID, orgID string) ([]domain.UserOrg, error) {
	orgID = strings.TrimSpace(orgID)
	if orgID == "" {
		return nil, response.NewAPIError(response.CodeValidation, "org_id is required", nil)
	}
	scope, err := s.assignmentScope(ctx, AssignRoute)
	if err != nil {
		return nil, err
	}
	if _, err := s.repo.GetByID(ctx, userID); err != nil {
		return nil, mapNotFound(err, "user not found")
	}
	if err := s.members.AddMembership(ctx, scope, userID, orgID); err != nil {
		switch {
		case errors.Is(err, membership.ErrScope), errors.Is(err, repository.ErrNotFound):
			return nil, response.NewAPIError(response.CodeNotFound, "organization not found", nil)
		case err == membership.ErrInvalid:
			return nil, response.NewAPIError(response.CodeValidation, "membership cannot be implicitly resumed", nil)
		default:
			return nil, err
		}
	}
	return s.repo.GetOrgs(ctx, userID)
}

// GetUserOrgs 返回用户的组织关联。账号的组织关系是跨组织可见性事实：
// 组织级管理员不能借它枚举其他组织的关系，因此与写入口使用同一道租户级闸门。
func (s *UserService) GetUserOrgs(ctx context.Context, id string) ([]domain.UserOrg, error) {
	if err := s.accountAuthority(ctx, routeGetUserOrgs); err != nil {
		return nil, err
	}
	if _, err := s.repo.GetByID(ctx, id); err != nil {
		return nil, mapNotFound(err, "user not found")
	}
	return s.repo.GetOrgs(ctx, id)
}

func (s *UserService) assignOrgs(ctx context.Context, userID string, orgIDs []string) ([]domain.UserOrg, error) {
	if _, err := s.repo.GetByID(ctx, userID); err != nil {
		return nil, mapNotFound(err, "user not found")
	}
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	bindings := make([]domain.UserOrg, 0, len(orgIDs))
	primarySet := false
	for i, orgID := range orgIDs {
		if seen[orgID] {
			return nil, response.NewAPIError(response.CodeValidation, "duplicate org_id", nil)
		}
		seen[orgID] = true
		if _, err := s.orgRepo.GetByID(ctx, orgID); err != nil {
			return nil, mapNotFound(err, "org not found: "+orgID)
		}
		bindings = append(bindings, domain.UserOrg{
			TenantID: tenantID, UserID: userID, OrgID: orgID, IsPrimary: i == 0,
		})
		if i == 0 {
			primarySet = true
		}
	}
	if len(bindings) > 0 && !primarySet {
		return nil, response.NewAPIError(response.CodeValidation, "primary org required", nil)
	}
	if err := s.repo.SetOrgs(ctx, userID, bindings); err != nil {
		return nil, err
	}
	return s.repo.GetOrgs(ctx, userID)
}

type UserCreateInput struct {
	Username          string   `json:"username,omitempty"`
	Phone             string   `json:"phone,omitempty"`
	Email             string   `json:"email,omitempty"`
	Password          string   `json:"password"`
	DisplayName       string   `json:"display_name,omitempty"`
	AvatarURL         string   `json:"avatar_url,omitempty"`
	Title             string   `json:"title,omitempty"`
	UserType          string   `json:"user_type,omitempty"`
	PreferredLanguage string   `json:"preferred_language,omitempty"`
	Locale            string   `json:"locale,omitempty"`
	Timezone          string   `json:"timezone,omitempty"`
	OrgIDs            []string `json:"org_ids,omitempty"`
	// Status 与 AllowUsernameOnly 仅供内部受信任通道（SCIM 2.0 RFC 7643）使用，不从管理面 JSON 解码。
	Status            string `json:"-"`
	AllowUsernameOnly bool   `json:"-"`
}

type UserUpdateInput struct {
	DisplayName       *string `json:"display_name,omitempty"`
	AvatarURL         *string `json:"avatar_url,omitempty"`
	Title             *string `json:"title,omitempty"`
	UserType          *string `json:"user_type,omitempty"`
	PreferredLanguage *string `json:"preferred_language,omitempty"`
	Locale            *string `json:"locale,omitempty"`
	Timezone          *string `json:"timezone,omitempty"`
}

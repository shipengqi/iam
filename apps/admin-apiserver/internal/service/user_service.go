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
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"gorm.io/gorm"
)

// UserService 处理用户生命周期业务逻辑。
type UserService struct {
	repo           repository.UserRepository
	orgRepo        repository.OrgRepository
	passwordPolicy PasswordPolicy
	eventPublisher EventPublisher // nil 表示无发布意图（单测/本地直连）
	eventReporter  EventReporter
	revocation     platformcred.SubjectRevocation
	lockoutClearer LockoutClearer
	scopes         ScopeResolver               // D2: tenant-level assignment authority
	members        repository.MemberRepository // D2: lifecycle-safe membership writes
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

func NewUserService(repo repository.UserRepository, orgRepo repository.OrgRepository) *UserService {
	return &UserService{
		repo: repo, orgRepo: orgRepo,
		passwordPolicy: DefaultPasswordPolicy(),
		eventReporter:  SlogEventReporter{},
	}
}

func (s *UserService) SetEventPublisher(p EventPublisher) { s.eventPublisher = p }
func (s *UserService) SetEventReporter(r EventReporter)   { s.eventReporter = r }
func (s *UserService) SetPasswordPolicy(p PasswordPolicy) { s.passwordPolicy = p }

// SetRevocation 注入 C3 作废深模块：四个凭据变更动作在写库前调用，失败即 503。
func (s *UserService) SetRevocation(r platformcred.SubjectRevocation) { s.revocation = r }

// SetLockoutClearer 注入跨服务解锁；nil 会让 Unlock 返回 503，绝不假成功。
func (s *UserService) SetLockoutClearer(c LockoutClearer) { s.lockoutClearer = c }

// SetAssignmentScope 注入 D2 成员分配权威。生产必须装配；未注入时保留
// 直接单元测试的旧行为，不把组织管理权限自动当作分配权限。
func (s *UserService) SetAssignmentScope(scopes ScopeResolver, members repository.MemberRepository) {
	s.scopes, s.members = scopes, members
}

// assignmentScope requires tenant-level assignment authority. Organization
// management scope, even when it covers the target org, is not sufficient:
// adding or replacing relationships changes the shared account's visibility.
func (s *UserService) assignmentScope(ctx context.Context, resource, action string) (datascope.Scope, error) {
	if s.scopes == nil {
		return datascope.Scope{TenantWide: true, Orgs: map[string]bool{}}, nil
	}
	scope, err := s.scopes.ResolveContext(ctx, resource, action)
	if err != nil {
		return datascope.Scope{}, response.NewAPIError(response.CodeStateUnavailable, "authoritative assignment state is unavailable", nil)
	}
	if !scope.TenantWide {
		return datascope.Scope{}, forbidden("member assignment requires tenant-level authority")
	}
	return scope, nil
}

// revokeBeforeWrite 是四个动作共用的唯一声明入口；调用方零分支、零编排。
func (s *UserService) revokeBeforeWrite(ctx context.Context, u *domain.User, reason platformcred.Reason) error {
	if s.revocation == nil {
		return response.NewAPIError(response.CodeStateUnavailable, "credential revocation not configured", nil)
	}
	return s.revocation.Revoke(ctx, platformcred.Scope{
		TenantID: u.TenantID, UserID: u.ID, Target: platformcred.TargetAccount, Reason: reason,
	})
}

// LogoutAll 是管理员显式账号级下线：只由 Target=account 决定范围，
// 不因为传入 userID 就把它包装成会话/单 Token 撤销。
func (s *UserService) LogoutAll(ctx context.Context, id string) error {
	u, err := s.repo.GetByID(ctx, id)
	if errors.Is(err, repository.ErrNotFound) {
		return response.NewAPIError(response.CodeNotFound, "user not found", nil)
	}
	if err != nil {
		return err
	}
	return s.revokeBeforeWrite(ctx, u, platformcred.ReasonLogoutAll)
}

var phoneRe = regexp.MustCompile(`^\+?[0-9]{7,20}$`)

// Create 管理员创建用户。手机号与邮箱至少提供一个，均做格式与唯一性校验。
func (s *UserService) Create(ctx context.Context, in UserCreateInput) (*domain.User, error) {
	// 建号与成员分配分别授权：请求带组织时，两种权限必须同时成立。
	if len(in.OrgIDs) > 0 {
		if _, err := s.assignmentScope(ctx, AssignResource, "post"); err != nil {
			return nil, err
		}
	}
	phone := strings.TrimSpace(in.Phone)
	email := strings.ToLower(strings.TrimSpace(in.Email))
	username := strings.TrimSpace(in.Username)

	if phone == "" && email == "" {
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

	if err := ValidatePassword(in.Password, s.passwordPolicy); err != nil {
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
		Status:            "active",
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

// Get / List 用户查询。
func (s *UserService) Get(ctx context.Context, id string) (*domain.User, error) {
	if strings.TrimSpace(id) == "" {
		return nil, response.NewAPIError(response.CodeValidation, "id is required", nil)
	}
	u, err := s.repo.GetByID(ctx, id)
	if err == repository.ErrNotFound {
		return nil, response.NewAPIError(response.CodeNotFound, "user not found", nil)
	}
	return u, err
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
	if _, err := s.orgRepo.GetByID(ctx, orgID); err == repository.ErrNotFound {
		return nil, response.NewAPIError(response.CodeNotFound, "org not found", nil)
	}
	return s.repo.ListByOrg(ctx, orgID, offset, limit)
}

// Update 更新用户基础字段（不含凭据与状态）。
func (s *UserService) Update(ctx context.Context, id string, in UserUpdateInput) (*domain.User, error) {
	u, err := s.repo.GetByID(ctx, id)
	if err == repository.ErrNotFound {
		return nil, response.NewAPIError(response.CodeNotFound, "user not found", nil)
	}
	if err != nil {
		return nil, err
	}
	if in.DisplayName != nil {
		name := strings.TrimSpace(*in.DisplayName)
		if name == "" {
			return nil, response.NewAPIError(response.CodeValidation, "display_name cannot be empty", nil)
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
	u.UpdatedAt = time.Now().UTC()
	if err := s.repo.Update(ctx, u); err != nil {
		return nil, err
	}
	return u, nil
}

// Touch 仅推进用户版本与更新时间。供 SCIM PATCH 修改 externalId 等扩展属性
// 时使用：这类变更不经过 Update/Bind* 等写方法，但必须推进 users.version，
// 才能让 SCIM 的 If-Match 与管理端写路径看到同一条 ETag。
func (s *UserService) Touch(ctx context.Context, id string) (*domain.User, error) {
	u, err := s.repo.GetByID(ctx, id)
	if err == repository.ErrNotFound {
		return nil, response.NewAPIError(response.CodeNotFound, "user not found", nil)
	}
	if err != nil {
		return nil, err
	}
	u.UpdatedAt = time.Now().UTC()
	if err := s.repo.Update(ctx, u); err != nil {
		return nil, err
	}
	return u, nil
}

// SetStatus 启用/停用用户；停用时发布事件使各实例撤销其会话。
func (s *UserService) SetStatus(ctx context.Context, id, status string) (*domain.User, error) {
	if status != "active" && status != "suspended" {
		return nil, response.NewAPIError(response.CodeValidation, "invalid status", nil)
	}
	u, err := s.repo.GetByID(ctx, id)
	if err == repository.ErrNotFound {
		return nil, response.NewAPIError(response.CodeNotFound, "user not found", nil)
	}
	if err != nil {
		return nil, err
	}
	if status == "suspended" {
		if err := s.revokeBeforeWrite(ctx, u, platformcred.ReasonDisabled); err != nil {
			return nil, err
		}
	}
	u.Status = status
	u.UpdatedAt = time.Now().UTC()
	if err := s.repo.Update(ctx, u); err != nil {
		return nil, err
	}
	if status == "suspended" {
		s.publish(ctx, u, "suspended")
	}
	return u, nil
}

// Unlock 清除失败计数与锁定时间（管理员解锁）。
func (s *UserService) Unlock(ctx context.Context, id string) (*domain.User, error) {
	u, err := s.repo.GetByID(ctx, id)
	if err == repository.ErrNotFound {
		return nil, response.NewAPIError(response.CodeNotFound, "user not found", nil)
	}
	if err != nil {
		return nil, err
	}
	u.FailedCount = 0
	u.LockedUntil = nil
	u.UpdatedAt = time.Now().UTC()
	if err := s.repo.Update(ctx, u); err != nil {
		return nil, err
	}
	// 真实计数在 auth-service 的 Redis 里；只清上面的 DB 列是假解锁。
	// 清失败返回 503 让管理员重试，绝不报告成功（幂等，重试安全）。
	if s.lockoutClearer == nil {
		return nil, response.NewAPIError(response.CodeStateUnavailable, "unlock unavailable: lockout clearer not configured", nil)
	}
	if err := s.lockoutClearer.Clear(ctx, u.TenantID, u.ID); err != nil {
		slog.Warn("unlock: lockout clear failed", "error", err, "tenant", u.TenantID, "user", u.ID)
		return nil, response.NewAPIError(response.CodeStateUnavailable, "unlock failed: lockout not cleared", nil)
	}
	return u, nil
}

// Delete 软删除用户并发布事件。
func (s *UserService) Delete(ctx context.Context, id string) error {
	u, err := s.repo.GetByID(ctx, id)
	if err == repository.ErrNotFound {
		return response.NewAPIError(response.CodeNotFound, "user not found", nil)
	}
	if err != nil {
		return err
	}
	if err := s.revokeBeforeWrite(ctx, u, platformcred.ReasonDeleted); err != nil {
		return err
	}
	if err := s.repo.Delete(ctx, id); err != nil {
		return err
	}
	s.publish(ctx, u, "deleted")
	return nil
}

// ChangePassword 修改密码：校验旧密码、强度策略，成功后发布事件（强制下线）。
func (s *UserService) ChangePassword(ctx context.Context, id, oldPassword, newPassword string) error {
	u, err := s.repo.GetByID(ctx, id)
	if err == repository.ErrNotFound {
		return response.NewAPIError(response.CodeNotFound, "user not found", nil)
	}
	if err != nil {
		return err
	}
	if !VerifyPassword(oldPassword, u.PasswordHash) {
		return response.NewAPIError(response.CodeValidation, "old password is incorrect", nil)
	}
	if err := ValidatePassword(newPassword, s.passwordPolicy); err != nil {
		return err
	}
	hash, err := HashPassword(newPassword)
	if err != nil {
		return err
	}
	if err := s.revokeBeforeWrite(ctx, u, platformcred.ReasonPasswordChanged); err != nil {
		return err
	}
	u.PasswordHash = hash
	u.UpdatedAt = time.Now().UTC()
	if err := s.repo.Update(ctx, u); err != nil {
		return err
	}
	s.publish(ctx, u, "password_changed")
	return nil
}

// ResetPassword 是管理通道（SCIM/管理员）改密，不校验旧密码。
func (s *UserService) ResetPassword(ctx context.Context, id, newPassword string) error {
	u, err := s.repo.GetByID(ctx, id)
	if err == repository.ErrNotFound {
		return response.NewAPIError(response.CodeNotFound, "user not found", nil)
	}
	if err != nil {
		return err
	}
	if err := ValidatePassword(newPassword, s.passwordPolicy); err != nil {
		return err
	}
	hash, err := HashPassword(newPassword)
	if err != nil {
		return err
	}
	if err := s.revokeBeforeWrite(ctx, u, platformcred.ReasonPasswordReset); err != nil {
		return err
	}
	u.PasswordHash = hash
	u.UpdatedAt = time.Now().UTC()
	if err := s.repo.Update(ctx, u); err != nil {
		return err
	}
	s.publish(ctx, u, "password_reset")
	return nil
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
	u, err := s.repo.GetByID(ctx, id)
	if err == repository.ErrNotFound {
		return nil, response.NewAPIError(response.CodeNotFound, "user not found", nil)
	}
	if err != nil {
		return nil, err
	}
	if u.Phone == phone {
		return u, nil
	}
	if exists, _ := s.repo.ExistsByPhone(ctx, phone); exists {
		return nil, response.NewAPIError(response.CodeConflict, "phone already exists", nil)
	}
	if err := s.revokeBeforeWrite(ctx, u, ReasonPhoneChanged); err != nil {
		return nil, err
	}
	u.Phone = phone
	u.UpdatedAt = time.Now().UTC()
	if err := s.repo.Update(ctx, u); err != nil {
		return nil, err
	}
	s.publish(ctx, u, "phone_changed")
	return u, nil
}

func (s *UserService) BindEmail(ctx context.Context, id, email string) (*domain.User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if _, err := mail.ParseAddress(email); err != nil {
		return nil, response.NewAPIError(response.CodeValidation, "invalid email format", nil)
	}
	u, err := s.repo.GetByID(ctx, id)
	if err == repository.ErrNotFound {
		return nil, response.NewAPIError(response.CodeNotFound, "user not found", nil)
	}
	if err != nil {
		return nil, err
	}
	if u.Email == email {
		return u, nil
	}
	if exists, _ := s.repo.ExistsByEmail(ctx, email); exists {
		return nil, response.NewAPIError(response.CodeConflict, "email already exists", nil)
	}
	if err := s.revokeBeforeWrite(ctx, u, ReasonEmailChanged); err != nil {
		return nil, err
	}
	u.Email = email
	u.UpdatedAt = time.Now().UTC()
	if err := s.repo.Update(ctx, u); err != nil {
		return nil, err
	}
	s.publish(ctx, u, "email_changed")
	return u, nil
}

// ClearPhone / ClearEmail 供 SCIM PUT/PATCH 的 remove 语义使用：
// 清空登录标识同样经过规范化、唯一性与撤销，不允许调用方直接写库。
func (s *UserService) ClearPhone(ctx context.Context, id string) (*domain.User, error) {
	u, err := s.repo.GetByID(ctx, id)
	if err == repository.ErrNotFound {
		return nil, response.NewAPIError(response.CodeNotFound, "user not found", nil)
	}
	if err != nil {
		return nil, err
	}
	if u.Phone == "" {
		return u, nil
	}
	if err := s.revokeBeforeWrite(ctx, u, ReasonPhoneChanged); err != nil {
		return nil, err
	}
	u.Phone = ""
	u.UpdatedAt = time.Now().UTC()
	if err := s.repo.Update(ctx, u); err != nil {
		return nil, err
	}
	s.publish(ctx, u, "phone_changed")
	return u, nil
}

func (s *UserService) ClearEmail(ctx context.Context, id string) (*domain.User, error) {
	u, err := s.repo.GetByID(ctx, id)
	if err == repository.ErrNotFound {
		return nil, response.NewAPIError(response.CodeNotFound, "user not found", nil)
	}
	if err != nil {
		return nil, err
	}
	if u.Email == "" {
		return u, nil
	}
	if err := s.revokeBeforeWrite(ctx, u, ReasonEmailChanged); err != nil {
		return nil, err
	}
	u.Email = ""
	u.UpdatedAt = time.Now().UTC()
	if err := s.repo.Update(ctx, u); err != nil {
		return nil, err
	}
	s.publish(ctx, u, "email_changed")
	return u, nil
}

// SetUsername 供 SCIM 改 userName：补齐 trim、非空与唯一性校验。
func (s *UserService) SetUsername(ctx context.Context, id, username string) (*domain.User, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return nil, response.NewAPIError(response.CodeValidation, "username cannot be empty", nil)
	}
	u, err := s.repo.GetByID(ctx, id)
	if err == repository.ErrNotFound {
		return nil, response.NewAPIError(response.CodeNotFound, "user not found", nil)
	}
	if err != nil {
		return nil, err
	}
	if u.Username == username {
		return u, nil
	}
	if exists, err := s.repo.ExistsByUsername(ctx, username); err != nil {
		return nil, err
	} else if exists {
		return nil, response.NewAPIError(response.CodeConflict, "username already exists", nil)
	}
	u.Username = username
	u.UpdatedAt = time.Now().UTC()
	if err := s.repo.Update(ctx, u); err != nil {
		return nil, err
	}
	s.publish(ctx, u, "username_changed")
	return u, nil
}

// SetOrgs 全量替换用户组织关联，只允许租户级分配权限执行。
func (s *UserService) SetOrgs(ctx context.Context, id string, orgIDs []string) ([]domain.UserOrg, error) {
	if _, err := s.assignmentScope(ctx, ReplaceOrgsResource, "put"); err != nil {
		return nil, err
	}
	return s.assignOrgs(ctx, id, orgIDs)
}

// AddMembership 只新增一个组织关系：保留其他组织、授权与共享凭据。
// 已存在有效关系时幂等返回；暂停关系不会被隐式恢复。
func (s *UserService) AddMembership(ctx context.Context, resource, action, userID, orgID string) ([]domain.UserOrg, error) {
	orgID = strings.TrimSpace(orgID)
	if orgID == "" {
		return nil, response.NewAPIError(response.CodeValidation, "org_id is required", nil)
	}
	scope, err := s.assignmentScope(ctx, resource, action)
	if err != nil {
		return nil, err
	}
	if s.members == nil {
		return nil, response.NewAPIError(response.CodeStateUnavailable, "membership store not configured", nil)
	}
	if _, err := s.repo.GetByID(ctx, userID); err != nil {
		if err == repository.ErrNotFound {
			return nil, response.NewAPIError(response.CodeNotFound, "user not found", nil)
		}
		return nil, err
	}
	if err := s.members.AddMembership(ctx, scope, userID, orgID); err != nil {
		switch {
		case err == membership.ErrScope, err == repository.ErrNotFound:
			return nil, response.NewAPIError(response.CodeNotFound, "organization not found", nil)
		case err == membership.ErrInvalid:
			return nil, response.NewAPIError(response.CodeValidation, "membership cannot be implicitly resumed", nil)
		default:
			return nil, err
		}
	}
	return s.repo.GetOrgs(ctx, userID)
}

// GetUserOrgs 返回用户的组织关联。
func (s *UserService) GetUserOrgs(ctx context.Context, id string) ([]domain.UserOrg, error) {
	if _, err := s.repo.GetByID(ctx, id); err == repository.ErrNotFound {
		return nil, response.NewAPIError(response.CodeNotFound, "user not found", nil)
	}
	return s.repo.GetOrgs(ctx, id)
}

func (s *UserService) assignOrgs(ctx context.Context, userID string, orgIDs []string) ([]domain.UserOrg, error) {
	if _, err := s.repo.GetByID(ctx, userID); err == repository.ErrNotFound {
		return nil, response.NewAPIError(response.CodeNotFound, "user not found", nil)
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
		if _, err := s.orgRepo.GetByID(ctx, orgID); err == repository.ErrNotFound {
			return nil, response.NewAPIError(response.CodeNotFound, "org not found: "+orgID, nil)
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

// publish 发布用户变更事件（非关键步骤：写库已提交，事件只影响其他实例的缓存清理）。
// 失败不回滚、不上抛——回滚会向调用方谎报「未生效」，重试也无法撤销已提交的写入；
// 但必须经 Reporter 留痕，禁止 `_ =` 静默吞掉。
func (s *UserService) publish(ctx context.Context, u *domain.User, action string) {
	if s.eventPublisher == nil {
		return
	}
	if err := s.eventPublisher.PublishUserChanged(ctx, u.TenantID, u.ID, action); err != nil {
		reporter := s.eventReporter
		if reporter == nil {
			reporter = SlogEventReporter{}
		}
		reporter.Degraded(ctx, u.TenantID, u.ID, action, err)
	}
	// 撤销不在这里做：四个凭据变更动作已在写库前调用 revokeBeforeWrite。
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

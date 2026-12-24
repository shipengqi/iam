package service

import (
	"context"
	"errors"
	"net/mail"
	"strings"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// UserReplaceInput describes one whole-resource SCIM User Account write. A nil
// field means "leave unchanged"; a pointer to "" means "clear".
type UserReplaceInput struct {
	Username          *string
	Email             *string
	Phone             *string
	DisplayName       *string
	AvatarURL         *string
	Title             *string
	UserType          *string
	PreferredLanguage *string
	Locale            *string
	Timezone          *string
	Status            *string
	Password          *string

	// UpdateExternalID 为 true 时同事务校验并写入 ExternalID（nil 表示清空）。
	UpdateExternalID bool
	ExternalID       *string

	// Force advances the version even when no core field changed (SCIM PUT / ext-only PATCH).
	Force bool
	// ExpectedVersion enforces optimistic locking inside the write transaction (SCIM If-Match).
	ExpectedVersion int64
	// WithinTx lets callers/tests hook additional dependent writes inside the same transaction.
	WithinTx func(context.Context) error
}

// SCIMUserRecord 是 SCIM User 资源的完整领域投影（账号 + 扩展 + 直接组归属）。
type SCIMUserRecord struct {
	User   domain.User
	Ext    *domain.SCIMUserExt
	Groups []domain.SCIMGroup
}

// SCIMGroupRecord 是 SCIM Group 资源的完整领域投影（组 + 直接成员 + 成员展示名）。
type SCIMGroupRecord struct {
	Group    domain.SCIMGroup
	Members  []domain.SCIMGroupMember
	Displays map[string]string
}

// SCIMMemberRef 是经过 HTTP 协议解析的成员引用；成员存在性与自引用由 SCIMProvisioner 校验。
type SCIMMemberRef struct {
	Value string
	Type  string // "User" or "Group"
}

// SCIMGroupPatchOp 描述一次组 PATCH 中的单条成员变更意图。
type SCIMGroupPatchOp struct {
	Kind     domain.MemberChangeKind
	TargetID string
	Members  []SCIMMemberRef
}

// SCIMGroupPatch 描述一次组 PATCH 的属性与成员变更集合。
type SCIMGroupPatch struct {
	DisplayName      *string
	UpdateExternalID bool
	ExternalID       *string
	MemberOps        []SCIMGroupPatchOp
}

// SCIMProvisioner 拥有 SCIM 2.0 用户、扩展属性与组供应的全部领域规则。
//
// 权威边界（ADR-0001 / ADR-0015）：本模块只供持有租户级 SCIM Bearer Token 的
// scim.Router 调用；管理面 HTTP 路由只持有严格受 RBAC/datascope 保护的 UserService，
// 两者在类型层彻底隔离，不再靠注释禁止管理面调用未设门禁的方法。
type SCIMProvisioner struct {
	users    *UserService
	groups   repository.SCIMGroupRepository
	userExts repository.SCIMUserExtRepository
}

// SCIMProvisioner 复用 UserService 内部的 UserAccount 与密码策略校验核心，构造独立的 SCIM 供给模块。
func (s *UserService) SCIMProvisioner(
	groups repository.SCIMGroupRepository,
	userExts repository.SCIMUserExtRepository,
) *SCIMProvisioner {
	if s == nil || groups == nil || userExts == nil {
		panic("service: SCIMProvisioner requires UserService, SCIMGroupRepository and SCIMUserExtRepository")
	}
	return &SCIMProvisioner{users: s, groups: groups, userExts: userExts}
}

// ── SCIM Users ────────────────────────────────────────────────────────────────

func (p *SCIMProvisioner) GetUser(ctx context.Context, id string) (SCIMUserRecord, error) {
	u, err := p.users.Get(ctx, id)
	if err != nil {
		return SCIMUserRecord{}, err
	}
	ext, err := p.loadUserExt(ctx, u.ID)
	if err != nil {
		return SCIMUserRecord{}, err
	}
	groups, err := p.groups.ListGroupsForMember(ctx, u.ID)
	if err != nil {
		return SCIMUserRecord{}, err
	}
	return SCIMUserRecord{User: *u, Ext: ext, Groups: groups}, nil
}

// ListUsers 分页读取用户并用 2 次批量查询补齐扩展属性与直接组归属（消除 2N+1）。
func (p *SCIMProvisioner) ListUsers(ctx context.Context, offset, limit int) ([]SCIMUserRecord, error) {
	rows, err := p.users.List(ctx, offset, limit)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return []SCIMUserRecord{}, nil
	}
	ids := make([]string, len(rows))
	for i := range rows {
		ids[i] = rows[i].ID
	}
	extsByUser, err := p.userExts.ListByUserIDs(ctx, ids)
	if err != nil {
		return nil, err
	}
	groupsByUser, err := p.groups.ListGroupsForMembers(ctx, ids)
	if err != nil {
		return nil, err
	}
	tenantID, _ := domain.TenantIDFromContext(ctx)
	out := make([]SCIMUserRecord, len(rows))
	for i := range rows {
		u := rows[i]
		var ext *domain.SCIMUserExt
		if found, ok := extsByUser[u.ID]; ok {
			cp := found
			ext = &cp
		} else {
			ext = &domain.SCIMUserExt{TenantID: tenantID, UserID: u.ID}
		}
		out[i] = SCIMUserRecord{User: u, Ext: ext, Groups: groupsByUser[u.ID]}
	}
	return out, nil
}

// CreateUser 在同一事务内校验 externalId 唯一性、创建共享用户账号并落盘 SCIM 扩展行。
func (p *SCIMProvisioner) CreateUser(ctx context.Context, in UserCreateInput, externalID *string) (SCIMUserRecord, error) {
	var created *domain.User
	var ext *domain.SCIMUserExt
	err := p.users.account.tx.Within(ctx, func(txctx context.Context) error {
		if err := p.ensureUserExternalIDUnique(txctx, "", externalID); err != nil {
			return err
		}
		u, err := p.users.createAccount(txctx, in)
		if err != nil {
			return err
		}
		ext = &domain.SCIMUserExt{TenantID: u.TenantID, UserID: u.ID, ExternalID: externalID}
		if err := p.userExts.Save(txctx, ext); err != nil {
			return err
		}
		created = u
		return nil
	})
	if err != nil {
		return SCIMUserRecord{}, err
	}
	return SCIMUserRecord{User: *created, Ext: ext}, nil
}

// ReplaceUser 通过 UserAccount.Apply 提交一次整包替换或 PATCH（含事务内 externalId 唯一性与扩展行写入）。
func (p *SCIMProvisioner) ReplaceUser(ctx context.Context, id string, in UserReplaceInput) (SCIMUserRecord, error) {
	var passwordChanged, emailChanged, phoneChanged, statusSuspended bool
	var previousHash, tenantID, userID string
	var historyCount int
	var savedExt *domain.SCIMUserExt

	change := AccountChange{
		Action: "user.update",
		Event:  "updated",
		WithinTx: func(txctx context.Context) error {
			if in.UpdateExternalID {
				if err := p.ensureUserExternalIDUnique(txctx, id, in.ExternalID); err != nil {
					return err
				}
				tid, _ := domain.TenantIDFromContext(txctx)
				savedExt = &domain.SCIMUserExt{TenantID: tid, UserID: id, ExternalID: in.ExternalID}
				if err := p.userExts.Save(txctx, savedExt); err != nil {
					return err
				}
			}
			if in.WithinTx != nil {
				if err := in.WithinTx(txctx); err != nil {
					return err
				}
			}
			if !passwordChanged {
				return nil
			}
			return p.users.passwordHistory.Record(txctx, tenantID, userID, previousHash, historyCount)
		},
		Prepare: func(c context.Context, u *domain.User) (bool, error) {
			if in.ExpectedVersion > 0 && u.Version != in.ExpectedVersion {
				return false, repository.ErrVersionConflict
			}
			changed := false
			if in.Username != nil {
				name := strings.TrimSpace(*in.Username)
				if name == "" {
					return false, response.NewAPIError(response.CodeValidation, "username cannot be empty", nil)
				}
				if u.Username != name {
					exists, err := p.users.repo.ExistsByUsername(c, name)
					if err != nil {
						return false, err
					}
					if exists {
						return false, response.NewAPIError(response.CodeConflict, "username already exists", nil)
					}
					u.Username = name
					changed = true
				}
			}
			if in.Email != nil {
				email := strings.ToLower(strings.TrimSpace(*in.Email))
				if email != "" {
					if _, err := mail.ParseAddress(email); err != nil {
						return false, response.NewAPIError(response.CodeValidation, "invalid email format", nil)
					}
					if u.Email != email {
						exists, err := p.users.repo.ExistsByEmail(c, email)
						if err != nil {
							return false, err
						}
						if exists {
							return false, response.NewAPIError(response.CodeConflict, "email already exists", nil)
						}
						emailChanged = true
					}
				} else if u.Email != "" {
					emailChanged = true
				}
				if u.Email != email {
					u.Email = email
					// 新地址尚未验证：不继承旧邮箱的验证时间，否则改绑后可绕过找回校验。
					u.EmailVerifiedAt = nil
					changed = true
				}
			}
			if in.Phone != nil {
				phone := strings.TrimSpace(*in.Phone)
				if phone != "" {
					if !phoneRe.MatchString(phone) {
						return false, response.NewAPIError(response.CodeValidation, "invalid phone format", nil)
					}
					if u.Phone != phone {
						exists, err := p.users.repo.ExistsByPhone(c, phone)
						if err != nil {
							return false, err
						}
						if exists {
							return false, response.NewAPIError(response.CodeConflict, "phone already exists", nil)
						}
						phoneChanged = true
					}
				} else if u.Phone != "" {
					phoneChanged = true
				}
				if u.Phone != phone {
					u.Phone = phone
					// 新号码尚未验证：不继承旧号码的验证时间。
					u.PhoneVerifiedAt = nil
					changed = true
				}
			}
			if in.Status != nil {
				status := *in.Status
				if status != domain.AccountActive && status != domain.AccountSuspended {
					return false, response.NewAPIError(response.CodeValidation, "invalid status", nil)
				}
				if u.Status != status {
					u.Status = status
					changed = true
				}
				statusSuspended = status == domain.AccountSuspended
			}
			if in.Password != nil {
				count, err := p.users.validatePassword(c, *in.Password)
				if err != nil {
					return false, err
				}
				if err := p.users.passwordHistory.RejectReuse(c, u.TenantID, u.ID, u.PasswordHash, *in.Password, count); err != nil {
					return false, err
				}
				hash, err := HashPassword(*in.Password)
				if err != nil {
					return false, err
				}
				previousHash, historyCount = u.PasswordHash, count
				tenantID, userID = u.TenantID, u.ID
				u.PasswordHash = hash
				passwordChanged = true
				changed = true
			}
			for _, edit := range []struct {
				target *string
				value  *string
			}{
				{&u.DisplayName, in.DisplayName}, {&u.AvatarURL, in.AvatarURL},
				{&u.Title, in.Title}, {&u.UserType, in.UserType},
				{&u.PreferredLanguage, in.PreferredLanguage}, {&u.Locale, in.Locale},
				{&u.Timezone, in.Timezone},
			} {
				if edit.value == nil {
					continue
				}
				value := strings.TrimSpace(*edit.value)
				if *edit.target != value {
					*edit.target = value
					changed = true
				}
			}
			if !changed && !in.Force && !in.UpdateExternalID {
				return true, nil
			}
			return false, nil
		},
		RevokeFor: func(*domain.User) platformcred.Reason {
			switch {
			case passwordChanged:
				return platformcred.ReasonPasswordReset
			case emailChanged:
				return ReasonEmailChanged
			case phoneChanged:
				return ReasonPhoneChanged
			case statusSuspended:
				return platformcred.ReasonDisabled
			default:
				return ""
			}
		},
	}
	updated, err := p.users.account.Apply(ctx, id, change)
	if err != nil {
		return SCIMUserRecord{}, err
	}
	if savedExt == nil {
		savedExt, err = p.loadUserExt(ctx, id)
		if err != nil {
			return SCIMUserRecord{}, err
		}
	}
	groups, err := p.groups.ListGroupsForMember(ctx, id)
	if err != nil {
		return SCIMUserRecord{}, err
	}
	return SCIMUserRecord{User: *updated, Ext: savedExt, Groups: groups}, nil
}

// DeleteUser 在同一事务内按期望版本软删账号并清理 SCIM 扩展行。
func (p *SCIMProvisioner) DeleteUser(ctx context.Context, id string, expectedVersion int64) error {
	return p.DeleteUserWith(ctx, id, expectedVersion, nil)
}

// DeleteUserWith 允许测试/扩展在同一删除事务内注入附加清理。
func (p *SCIMProvisioner) DeleteUserWith(ctx context.Context, id string, expectedVersion int64, extra func(context.Context) error) error {
	return p.users.account.RemoveWithVersion(ctx, id, expectedVersion, func(txctx context.Context) error {
		if err := p.userExts.Delete(txctx, id); err != nil && !errors.Is(err, repository.ErrNotFound) {
			return err
		}
		if extra != nil {
			return extra(txctx)
		}
		return nil
	})
}

func (p *SCIMProvisioner) loadUserExt(ctx context.Context, userID string) (*domain.SCIMUserExt, error) {
	ext, err := p.userExts.GetByUserID(ctx, userID)
	if errors.Is(err, repository.ErrNotFound) {
		tenantID, _ := domain.TenantIDFromContext(ctx)
		return &domain.SCIMUserExt{TenantID: tenantID, UserID: userID}, nil
	}
	return ext, err
}

func (p *SCIMProvisioner) ensureUserExternalIDUnique(ctx context.Context, selfUserID string, externalID *string) error {
	if externalID == nil || *externalID == "" {
		return nil
	}
	other, err := p.userExts.GetByExternalID(ctx, *externalID)
	if errors.Is(err, repository.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if other.UserID != selfUserID {
		return response.NewAPIError(response.CodeConflict, "externalId already exists", nil)
	}
	return nil
}

// ── SCIM Groups ───────────────────────────────────────────────────────────────

func (p *SCIMProvisioner) GetGroup(ctx context.Context, id string) (SCIMGroupRecord, error) {
	group, err := p.groups.GetByID(ctx, id)
	if err != nil {
		return SCIMGroupRecord{}, err
	}
	return p.hydrateGroup(ctx, *group)
}

func (p *SCIMProvisioner) ListGroups(ctx context.Context, offset, limit int) ([]SCIMGroupRecord, error) {
	rows, err := p.groups.List(ctx, offset, limit)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return []SCIMGroupRecord{}, nil
	}
	groupIDs := make([]string, len(rows))
	for i := range rows {
		groupIDs[i] = rows[i].ID
	}
	allMembers, err := p.groups.ListMembersForGroups(ctx, groupIDs)
	if err != nil {
		return nil, err
	}
	membersByGroup := make(map[string][]domain.SCIMGroupMember, len(rows))
	for _, m := range allMembers {
		membersByGroup[m.GroupID] = append(membersByGroup[m.GroupID], m)
	}
	displays, err := p.memberDisplays(ctx, allMembers)
	if err != nil {
		return nil, err
	}
	out := make([]SCIMGroupRecord, len(rows))
	for i := range rows {
		out[i] = SCIMGroupRecord{
			Group:    rows[i],
			Members:  membersByGroup[rows[i].ID],
			Displays: displays,
		}
	}
	return out, nil
}

func (p *SCIMProvisioner) CreateGroup(ctx context.Context, displayName string, externalID *string, refs []SCIMMemberRef) (SCIMGroupRecord, error) {
	displayName = strings.TrimSpace(displayName)
	if displayName == "" {
		return SCIMGroupRecord{}, response.NewAPIError(response.CodeValidation, "displayName is required", nil)
	}
	tenantID, _ := domain.TenantIDFromContext(ctx)
	group := &domain.SCIMGroup{
		ID: NewID("g"), TenantID: tenantID,
		ExternalID: externalID, DisplayName: displayName, Version: 1,
	}
	members, err := p.resolveMemberRefs(ctx, tenantID, group.ID, refs)
	if err != nil {
		return SCIMGroupRecord{}, err
	}
	if err := p.groups.CreateWithMembers(ctx, group, members); err != nil {
		return SCIMGroupRecord{}, err
	}
	displays, err := p.memberDisplays(ctx, members)
	if err != nil {
		return SCIMGroupRecord{}, err
	}
	return SCIMGroupRecord{Group: *group, Members: members, Displays: displays}, nil
}

func (p *SCIMProvisioner) ReplaceGroup(
	ctx context.Context, id string, expectedVersion int64,
	displayName string, externalID *string, refs []SCIMMemberRef,
) (SCIMGroupRecord, error) {
	group, err := p.groups.GetByID(ctx, id)
	if err != nil {
		return SCIMGroupRecord{}, err
	}
	if expectedVersion > 0 && group.Version != expectedVersion {
		return SCIMGroupRecord{}, versionAwareError(repository.ErrVersionConflict)
	}
	displayName = strings.TrimSpace(displayName)
	if displayName == "" {
		return SCIMGroupRecord{}, response.NewAPIError(response.CodeValidation, "displayName is required", nil)
	}
	tenantID, _ := domain.TenantIDFromContext(ctx)
	members, err := p.resolveMemberRefs(ctx, tenantID, id, refs)
	if err != nil {
		return SCIMGroupRecord{}, err
	}
	group.DisplayName = displayName
	group.ExternalID = externalID
	if err := p.groups.UpdateWithMembers(ctx, group, members); err != nil {
		return SCIMGroupRecord{}, err
	}
	return p.hydrateGroup(ctx, *group)
}

func (p *SCIMProvisioner) PatchGroup(ctx context.Context, id string, expectedVersion int64, patch SCIMGroupPatch) (SCIMGroupRecord, error) {
	group, err := p.groups.GetByID(ctx, id)
	if err != nil {
		return SCIMGroupRecord{}, err
	}
	if expectedVersion > 0 && group.Version != expectedVersion {
		return SCIMGroupRecord{}, versionAwareError(repository.ErrVersionConflict)
	}
	if patch.DisplayName != nil {
		name := strings.TrimSpace(*patch.DisplayName)
		if name == "" {
			return SCIMGroupRecord{}, response.NewAPIError(response.CodeValidation, "displayName must be a non-empty string", nil)
		}
		group.DisplayName = name
	}
	if patch.UpdateExternalID {
		group.ExternalID = patch.ExternalID
	}
	tenantID, _ := domain.TenantIDFromContext(ctx)
	changes := make([]domain.MemberChange, 0, len(patch.MemberOps))
	for _, op := range patch.MemberOps {
		switch op.Kind {
		case domain.MemberChangeRemove:
			changes = append(changes, domain.MemberChange{Kind: domain.MemberChangeRemove, TargetID: op.TargetID})
		case domain.MemberChangeAdd, domain.MemberChangeReplace:
			members, err := p.resolveMemberRefs(ctx, tenantID, id, op.Members)
			if err != nil {
				return SCIMGroupRecord{}, err
			}
			changes = append(changes, domain.MemberChange{Kind: op.Kind, Members: members})
		}
	}
	if err := p.groups.ApplyMemberChanges(ctx, id, changes, group); err != nil {
		return SCIMGroupRecord{}, err
	}
	return p.hydrateGroup(ctx, *group)
}

func (p *SCIMProvisioner) DeleteGroup(ctx context.Context, id string, expectedVersion int64) error {
	return p.groups.DeleteVersion(ctx, id, expectedVersion)
}

func (p *SCIMProvisioner) hydrateGroup(ctx context.Context, group domain.SCIMGroup) (SCIMGroupRecord, error) {
	members, err := p.groups.ListMembers(ctx, group.ID)
	if err != nil {
		return SCIMGroupRecord{}, err
	}
	displays, err := p.memberDisplays(ctx, members)
	if err != nil {
		return SCIMGroupRecord{}, err
	}
	return SCIMGroupRecord{Group: group, Members: members, Displays: displays}, nil
}

func (p *SCIMProvisioner) resolveMemberRefs(ctx context.Context, tenantID, groupID string, refs []SCIMMemberRef) ([]domain.SCIMGroupMember, error) {
	out := make([]domain.SCIMGroupMember, 0, len(refs))
	for _, ref := range refs {
		value := strings.TrimSpace(ref.Value)
		if value == "" {
			return nil, response.NewAPIError(response.CodeValidation, "member value is required", nil)
		}
		if ref.Type != "User" && ref.Type != "Group" {
			return nil, response.NewAPIError(response.CodeValidation, "member type must be User or Group", nil)
		}
		if value == groupID {
			return nil, response.NewAPIError(response.CodeValidation, "group cannot be its own member", nil)
		}
		if ref.Type == "User" {
			if _, err := p.users.repo.GetByID(ctx, value); err != nil {
				return nil, err
			}
		} else if _, err := p.groups.GetByID(ctx, value); err != nil {
			return nil, err
		}
		out = append(out, domain.SCIMGroupMember{
			TenantID: tenantID, GroupID: groupID, MemberID: value, MemberType: ref.Type,
		})
	}
	return out, nil
}

func (p *SCIMProvisioner) memberDisplays(ctx context.Context, members []domain.SCIMGroupMember) (map[string]string, error) {
	out := make(map[string]string, len(members))
	var groupIDs, userIDs []string
	for _, m := range members {
		if m.MemberType == "Group" {
			groupIDs = append(groupIDs, m.MemberID)
		} else {
			userIDs = append(userIDs, m.MemberID)
		}
	}
	if len(groupIDs) > 0 {
		groups, err := p.groups.ListByIDs(ctx, groupIDs)
		if err != nil {
			return nil, err
		}
		for i := range groups {
			out[groups[i].ID] = groups[i].DisplayName
		}
	}
	if len(userIDs) > 0 {
		users, err := p.users.repo.ListByIDs(ctx, userIDs)
		if err != nil {
			return nil, err
		}
		for i := range users {
			out[users[i].ID] = users[i].DisplayName
		}
	}
	return out, nil
}

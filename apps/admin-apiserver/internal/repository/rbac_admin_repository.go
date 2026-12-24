package repository

import (
	"context"
	"errors"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/membership"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// RoleStore 是角色定义的租户级持久化 seam。
type RoleStore interface {
	CreateRole(ctx context.Context, role *domain.Role) error
	GetRole(ctx context.Context, id string) (*domain.Role, error)
	ListRoles(ctx context.Context, q string, scope datascope.Scope, offset, limit int, orgID string) ([]domain.Role, int64, error)
	UpdateRole(ctx context.Context, role *domain.Role) error
	DeleteRole(ctx context.Context, id string) error
}

// PermissionStore 是权限点定义的租户级持久化 seam。
type PermissionStore interface {
	CreatePermission(ctx context.Context, p *domain.Permission) error
	GetPermission(ctx context.Context, id string) (*domain.Permission, error)
	ListPermissionsByIDs(ctx context.Context, ids []string) ([]domain.Permission, error)
	ListPermissions(ctx context.Context, q string, offset, limit int) ([]domain.Permission, int64, error)
	DeletePermission(ctx context.Context, id string) error
}

// RoleBindingStore 是用户-角色绑定的租户级持久化 seam。
type RoleBindingStore interface {
	CreateBinding(ctx context.Context, b *domain.RoleBinding) error
	GetBinding(ctx context.Context, id string) (*domain.RoleBinding, error)
	ListBindings(ctx context.Context, userID string, scope datascope.Scope) ([]domain.RoleBinding, error)
	ListBindingsPage(ctx context.Context, userID, roleID, q string, scope datascope.Scope, offset, limit int) ([]domain.RoleBinding, int64, error)
	DeleteBinding(ctx context.Context, id string) error
}

// RolePermissionStore 是角色-权限关联的租户级持久化 seam。
type RolePermissionStore interface {
	GrantPermission(ctx context.Context, tenantID, roleID, permissionID string) error
	RevokePermission(ctx context.Context, tenantID, roleID, permissionID string) error
	ListRolePermissions(ctx context.Context, roleID string) ([]domain.RolePermission, error)
	ListRolePermissionIDsByRoles(ctx context.Context, roleIDs []string) (map[string][]string, error)
	SetRolePermissions(ctx context.Context, tenantID, roleID string, current, target []string, authorize func(context.Context, []string, []string) error) ([]string, int64, error)
}

// RoleExclusionStore 是 SoD 互斥角色规则的租户级持久化 seam。
type RoleExclusionStore interface {
	CreateRoleExclusion(ctx context.Context, e *domain.RoleExclusion) error
	ListRoleExclusions(ctx context.Context, tenantID string) ([]domain.RoleExclusion, error)
	DeleteRoleExclusion(ctx context.Context, id string) error
}

// RBACRepository 组合五个窄能力 seam，供 RBACAdminService 与装配层使用。
// 所有写操作经 tenantForDeclared 守卫，集合读把调用方组织数据范围下推到 SQL。
type RBACRepository interface {
	RoleStore
	PermissionStore
	RoleBindingStore
	RolePermissionStore
	RoleExclusionStore
}

// GormRBACRepository 是 RBACRepository 的 GORM 实现。
type GormRBACRepository struct {
	store *db.Store
}

func NewGormRBACRepository(store *db.Store) *GormRBACRepository {
	return &GormRBACRepository{store: store}
}

var _ RBACRepository = (*GormRBACRepository)(nil)

func (r *GormRBACRepository) scoped(ctx context.Context) (*gorm.DB, error) {
	if r == nil || r.store == nil {
		return nil, errors.New("rbac admin: store not configured")
	}
	return db.QueryTenant(ctx, r.store)
}

// --- Roles ---

func (r *GormRBACRepository) CreateRole(ctx context.Context, role *domain.Role) error {
	if _, err := tenantForDeclared(ctx, role.TenantID); err != nil {
		return err
	}
	if role.ID == "" {
		role.ID = uuid.NewString()
	}
	return uow.New(r.store).Change(ctx, "role.create", []string{role.ID}, func(ctx context.Context) error {
		s, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		if role.ScopeType == "" {
			role.ScopeType = domain.ScopeOrganization
		}
		if role.ScopeType != domain.ScopeOrganization && role.ScopeType != domain.ScopeTenant {
			return errors.New("role: invalid scope type")
		}
		if role.ScopeType == domain.ScopeTenant && role.OrgID != "" {
			return errors.New("role: tenant scope cannot have an organization owner")
		}
		if role.ID == "" {
			role.ID = uuid.NewString()
		}
		now := time.Now().UTC()
		role.CreatedAt, role.UpdatedAt = now, now
		return duplicateError(s.Create(role).Error)

	})
}

func (r *GormRBACRepository) GetRole(ctx context.Context, id string) (*domain.Role, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var role domain.Role
	if err := s.Where("id = ?", id).First(&role).Error; err != nil {
		return nil, err
	}
	return &role, nil
}

// orgReadScopeEmpty 表示调用方没有任何可观测组织：调用方必须直接得到空结果，
// 不能把空集合下推成「没有组织谓词」的全租户查询。
func orgReadScopeEmpty(scope datascope.Scope) bool {
	return !scope.TenantWide && len(scope.Orgs) == 0
}

func (r *GormRBACRepository) ListRoles(ctx context.Context, q string, scope datascope.Scope, offset, limit int, orgID string) ([]domain.Role, int64, error) {
	if orgReadScopeEmpty(scope) {
		return []domain.Role{}, 0, nil
	}
	// Count 与 Find 各自构造语句：复用同一个句柄会让分页读继承计数的 SQL
	// （与 ListBindingsPage 同一理由）。谓词只由 rolesQuery 产生。
	countQuery, err := r.rolesQuery(ctx, q, scope, orgID)
	if err != nil {
		return nil, 0, err
	}
	var total int64
	if err := countQuery.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	listQuery, err := r.rolesQuery(ctx, q, scope, orgID)
	if err != nil {
		return nil, 0, err
	}
	var roles []domain.Role
	if err := listQuery.Order("created_at DESC").Offset(offset).Limit(boundedLimit(limit)).Find(&roles).Error; err != nil {
		return nil, 0, err
	}
	return roles, total, nil
}

// rolesQuery 是角色分页读的唯一谓词来源。
// 组织范围下推：租户级角色与范围外组织的角色在 SQL 侧就被排除，
// 分页与 total 因此只统计调用方真正可观测的角色（ADMIN-23）。
func (r *GormRBACRepository) rolesQuery(ctx context.Context, q string, scope datascope.Scope, orgID string) (*gorm.DB, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	query := s.Model(&domain.Role{})
	if orgID != "" {
		bindings, err := r.bindingsPageQuery(ctx, "", "", "", scope)
		if err != nil {
			return nil, err
		}
		query = query.Where("scope_type = ? AND id IN (?)", domain.ScopeOrganization,
			bindings.Select("role_bindings.role_id").Where("role_bindings.org_id = ?", orgID))
	}
	if q != "" {
		query = query.Where(`code LIKE ? ESCAPE '\' OR name LIKE ? ESCAPE '\' OR description LIKE ? ESCAPE '\'`, likePattern(q), likePattern(q), likePattern(q))
	}
	if !scope.TenantWide {
		orgs, _ := datascope.VisibleOrgIDs(scope)
		query = query.Where("scope_type = ? AND org_id IN ?", domain.ScopeOrganization, orgs)
	}
	return query, nil
}

// likePattern 把用户关键词收口为字面量 LIKE 模式：% 与 _ 只作为普通字符匹配。
func likePattern(q string) string {
	q = strings.ReplaceAll(q, `\`, `\\`)
	q = strings.ReplaceAll(q, "%", `\%`)
	q = strings.ReplaceAll(q, "_", `\_`)
	return "%" + q + "%"
}

func (r *GormRBACRepository) UpdateRole(ctx context.Context, role *domain.Role) error {
	if _, err := tenantForDeclared(ctx, role.TenantID); err != nil {
		return err
	}
	return uow.New(r.store).Change(ctx, "role.update", []string{role.ID}, func(ctx context.Context) error {
		s, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		role.UpdatedAt = time.Now().UTC()
		return duplicateError(s.Model(&domain.Role{}).Where("id = ? AND tenant_id = ?", role.ID, role.TenantID).
			Updates(map[string]any{
				"code": role.Code, "name": role.Name, "description": role.Description,
				"parent_id": role.ParentID, "updated_at": role.UpdatedAt,
			}).Error)

	})
}

func (r *GormRBACRepository) DeleteRole(ctx context.Context, id string) error {
	return uow.New(r.store).Change(ctx, "role.delete", []string{id}, func(ctx context.Context) error {
		s, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		// 软删（roles 有 deleted_at），同时清理所有指向该角色的引用，避免留下
		// 悬空绑定/委托/互斥规则或失效的父子角色指针。
		now := time.Now().UTC()
		return s.Transaction(func(tx *gorm.DB) error {
			return deleteRoleWithReferences(tx, id, now)
		})

	})
}

// deleteRoleWithReferences 在同一事务内软删角色并收口四类引用：
// 用户绑定与组绑定撤销、角色委托撤销、互斥规则删除、子角色解除父指针，
// 最后删除角色-权限关联。子角色保留但不再指向已删除父角色，否则后续
// 更新子角色时会因父角色不可见而失败。
func deleteRoleWithReferences(tx *gorm.DB, id string, now time.Time) error {
	if err := tx.Model(&domain.Role{}).Where("id = ?", id).
		Updates(map[string]any{"deleted_at": now, "updated_at": now}).Error; err != nil {
		return err
	}
	if err := tx.Model(&domain.RoleBinding{}).Where("role_id = ? AND revoked_at IS NULL", id).
		Update("revoked_at", now).Error; err != nil {
		return err
	}
	if err := tx.Model(&domain.GroupRoleBinding{}).Where("role_id = ? AND revoked_at IS NULL", id).
		Update("revoked_at", now).Error; err != nil {
		return err
	}
	// 委托既可能以该角色为目标，也可能以该角色的绑定为来源；两者都要失效。
	if err := tx.Model(&domain.RoleDelegation{}).
		Where("revoked_at IS NULL AND (role_id = ? OR delegate_binding_id IN (SELECT id FROM role_bindings WHERE role_id = ?))", id, id).
		Update("revoked_at", now).Error; err != nil {
		return err
	}
	if err := tx.Where("role_a_id = ? OR role_b_id = ?", id, id).
		Delete(&domain.RoleExclusion{}).Error; err != nil {
		return err
	}
	if err := tx.Model(&domain.Role{}).Where("parent_id = ?", id).
		Updates(map[string]any{"parent_id": "", "updated_at": now}).Error; err != nil {
		return err
	}
	return tx.Where("role_id = ?", id).Delete(&domain.RolePermission{}).Error
}

// --- Permissions ---

func (r *GormRBACRepository) CreatePermission(ctx context.Context, p *domain.Permission) error {
	if _, err := tenantForDeclared(ctx, p.TenantID); err != nil {
		return err
	}
	if p.ID == "" {
		p.ID = uuid.NewString()
	}
	return uow.New(r.store).Change(ctx, "permission.create", []string{p.ID}, func(ctx context.Context) error {
		s, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		if p.ID == "" {
			p.ID = uuid.NewString()
		}
		p.CreatedAt = time.Now().UTC()
		return duplicateError(s.Create(p).Error)

	})
}

func (r *GormRBACRepository) GetPermission(ctx context.Context, id string) (*domain.Permission, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var p domain.Permission
	if err := s.Where("id = ?", id).First(&p).Error; err != nil {
		return nil, err
	}
	return &p, nil
}

// ListPermissionsByIDs 批量读取权限点定义，避免继承链与角色超集校验逐条回查。
func (r *GormRBACRepository) ListPermissionsByIDs(ctx context.Context, ids []string) ([]domain.Permission, error) {
	if len(ids) == 0 {
		return []domain.Permission{}, nil
	}
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var out []domain.Permission
	if err := s.Where("id IN ?", ids).Find(&out).Error; err != nil {
		return nil, err
	}
	return out, nil
}

func (r *GormRBACRepository) ListPermissions(ctx context.Context, q string, offset, limit int) ([]domain.Permission, int64, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, 0, err
	}
	query := s.Model(&domain.Permission{})
	if q != "" {
		query = query.Where(`code LIKE ? ESCAPE '\' OR resource LIKE ? ESCAPE '\' OR action LIKE ? ESCAPE '\' OR description LIKE ? ESCAPE '\'`,
			likePattern(q), likePattern(q), likePattern(q), likePattern(q))
	}
	var total int64
	if err := query.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var list []domain.Permission
	if err := query.Order("created_at DESC").Offset(offset).Limit(boundedLimit(limit)).Find(&list).Error; err != nil {
		return nil, 0, err
	}
	return list, total, nil
}

func (r *GormRBACRepository) DeletePermission(ctx context.Context, id string) error {
	return uow.New(r.store).Change(ctx, "permission.delete", []string{id}, func(ctx context.Context) error {
		s, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		return s.Transaction(func(tx *gorm.DB) error {
			if err := tx.Where("permission_id = ?", id).Delete(&domain.RolePermission{}).Error; err != nil {
				return err
			}
			return tx.Where("id = ?", id).Delete(&domain.Permission{}).Error
		})

	})
}

// --- Bindings ---

func (r *GormRBACRepository) CreateBinding(ctx context.Context, b *domain.RoleBinding) error {
	if _, err := tenantForDeclared(ctx, b.TenantID); err != nil {
		return err
	}
	if b.ID == "" {
		b.ID = uuid.NewString()
	}
	return uow.New(r.store).Change(ctx, "role_binding.create", []string{b.ID, b.UserID, b.RoleID}, func(ctx context.Context) error {
		s, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		if b.ID == "" {
			b.ID = uuid.NewString()
		}
		b.CreatedAt = time.Now().UTC()
		return s.Transaction(func(tx *gorm.DB) error {
			var role domain.Role
			if err := tx.First(&role, "id = ? AND tenant_id = ?", b.RoleID, b.TenantID).Error; err != nil {
				return err
			}
			if role.ScopeType == domain.ScopeTenant {
				if b.OrgID != "" || b.Inherit {
					return response.NewAPIError(response.CodeValidation, "binding: tenant role requires an independent tenant grant", nil)
				}
				b.SourceType = domain.BindingTenant
			} else if role.ScopeType == domain.ScopeOrganization {
				if b.OrgID == "" || (role.OrgID != "" && role.OrgID != b.OrgID) {
					return response.NewAPIError(response.CodeValidation, "binding: organization role requires its member scope", nil)
				}
				b.SourceType = domain.BindingMembership
			} else {
				return response.NewAPIError(response.CodeValidation, "binding: unknown role scope", nil)
			}
			if err := lockBindingSubject(tx, b); err != nil {
				return err
			}
			if b.OrgID != "" {
				var member domain.UserOrg
				lookup := membership.ActiveMembership(tx.Where("user_id = ? AND org_id = ?", b.UserID, b.OrgID), "")
				if err := lookup.First(&member).Error; err != nil {
					return err
				}
				b.MembershipID = &member.ID
			} else {
				b.MembershipID = nil
			}
			b.RevokedAt = nil
			return duplicateError(tx.Create(b).Error)
		})

	})
}

// lockBindingSubject 在写事务内锁定 binding 的主体行。
// 主体有两套互不重叠的身份存储：普通账号在 users，client_credentials 服务账号
// 的机器 subject（svc_ 前缀）在 apps.service_account_id，不建 users 行也不进 SCIM
// （见 migrations/postgres/000029_service_accounts.up.sql）。按 users.id 无条件加锁
// 会让合法的服务账号绑定以 ErrRecordNotFound（HTTP 500）失败；按前缀选择被锁定的
// 行既修正这一点，也继续保证主体在校验与写入之间不会被删除或被改写 subject。
func lockBindingSubject(tx *gorm.DB, b *domain.RoleBinding) error {
	lock := clause.Locking{Strength: "UPDATE"}
	if strings.HasPrefix(b.UserID, "svc_") {
		// 机器主体没有成员生命周期，组织级绑定对它没有可绑定的来源关系。
		if b.OrgID != "" || b.Inherit {
			return errors.New("binding: service account requires an independent tenant grant")
		}
		var app domain.App
		if err := tx.Clauses(lock).First(&app, "service_account_id = ?", b.UserID).Error; err != nil {
			if isNotFound(err) {
				return ErrNotFound
			}
			return err
		}
		return nil
	}
	var user domain.User
	if err := tx.Clauses(lock).First(&user, "id = ?", b.UserID).Error; err != nil {
		if isNotFound(err) {
			return ErrNotFound
		}
		return err
	}
	return nil
}

// GetBinding and ListBindings are management reads of grants in force. They
// compose the same authority as authorization (EffectiveBindings), so a grant
// the console shows is one the policy decision can actually honour.
func (r *GormRBACRepository) GetBinding(ctx context.Context, id string) (*domain.RoleBinding, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var b domain.RoleBinding
	if err := membership.EffectiveBindings(s).First(&b, "id = ?", id).Error; err != nil {
		return nil, err
	}
	return &b, nil
}

// ListBindings 返回单个主体的全部有效授权，供写侧 SoD 检查使用。
//
// 它必须看到该主体的每一条授权（截断会静默放过互斥角色冲突），因此这里不设
// 行数上限；代价是必须给出 subject——空 subject 会退化成全租户扫描，直接拒绝。
// 管理台的分页读走 ListBindingsPage。
func (r *GormRBACRepository) ListBindings(ctx context.Context, userID string, scope datascope.Scope) ([]domain.RoleBinding, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil, response.NewAPIError(response.CodeValidation, "binding subject is required", nil)
	}
	if orgReadScopeEmpty(scope) {
		return []domain.RoleBinding{}, nil
	}
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var out []domain.RoleBinding
	query := membership.EffectiveBindings(s).Where("user_id = ?", userID).Order("created_at DESC")
	if !scope.TenantWide {
		query = bindingScopePredicate(query, scope)
	}
	if err := query.Find(&out).Error; err != nil {
		return nil, err
	}
	return out, nil
}

// bindingScopePredicate 把组织数据范围下推成 SQL 谓词。
// 普通绑定只看命中的组织；继承型绑定的作用面覆盖整棵子树，只有子树全部
// 在范围内才可观测——这就是 rbac.SubjectScope.Covers(org, true)，
// 由 datascope.VisibleOrgIDs 投影成两套组织集合。
func bindingScopePredicate(q *gorm.DB, scope datascope.Scope) *gorm.DB {
	orgs, inheritOrgs := datascope.VisibleOrgIDs(scope)
	return q.Where(
		"(role_bindings.inherit = ? AND role_bindings.org_id IN ?) OR (role_bindings.inherit = ? AND role_bindings.org_id IN ?)",
		false, orgs, true, inheritOrgs,
	)
}

func (r *GormRBACRepository) ListBindingsPage(ctx context.Context, userID, roleID, q string, scope datascope.Scope, offset, limit int) ([]domain.RoleBinding, int64, error) {
	if orgReadScopeEmpty(scope) {
		return []domain.RoleBinding{}, 0, nil
	}
	// Count 与 Find 各自构造语句：GORM 的 Count 会改写共享 Statement 的 Selects，
	// 复用同一个句柄会让分页读继承计数的投影。两条语句的谓词与 join 由
	// bindingsPageQuery 统一产生，不会各自漂移。
	countQuery, err := r.bindingsPageQuery(ctx, userID, roleID, q, scope)
	if err != nil {
		return nil, 0, err
	}
	var total int64
	if err := countQuery.Distinct("role_bindings.id").Count(&total).Error; err != nil {
		return nil, 0, err
	}
	listQuery, err := r.bindingsPageQuery(ctx, userID, roleID, q, scope)
	if err != nil {
		return nil, 0, err
	}
	var out []domain.RoleBinding
	if err := listQuery.Distinct("role_bindings.*").Order("role_bindings.created_at DESC").Offset(offset).Limit(boundedLimit(limit)).Find(&out).Error; err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

// bindingsPageQuery 是分页读的唯一谓词来源。join 只作用于读查询，不改变有效
// 授权的判据：主体集合仍由 EffectiveBindings 决定，join 只补名称用于展示与搜索。
func (r *GormRBACRepository) bindingsPageQuery(ctx context.Context, userID, roleID, q string, scope datascope.Scope) (*gorm.DB, error) {
	// 查询带 JOIN 时租户条件必须限定表名，否则 `tenant_id` 在 users/apps/roles/
	// role_bindings 之间产生歧义；Count 的目的地是 int64，也必须显式绑定
	// Model，否则 GORM 无法推断表。两者都用仓库既有的 TenantOf + Model 口径。
	spec, err := db.TenantOf(ctx, "role_bindings")
	if err != nil {
		return nil, err
	}
	joined, err := r.store.Query(ctx, spec)
	if err != nil {
		return nil, err
	}
	// 主体可能是 users 里的账号，也可能是 apps.service_account_id 里的机器 subject
	// （svc_ 前缀）。两处都用 LEFT JOIN：INNER JOIN users 会把服务账号绑定从视图里
	// 整条抹掉，让「已授予但查不到」变成无法撤回的授权。roles 仍用 INNER JOIN，
	// 因为 EffectiveBindings 已要求角色存在且未删除。
	query := membership.EffectiveBindings(joined.Model(&domain.RoleBinding{})).
		Joins("LEFT JOIN users u ON u.id = role_bindings.user_id AND u.tenant_id = role_bindings.tenant_id").
		Joins("LEFT JOIN apps a ON a.service_account_id = role_bindings.user_id AND a.tenant_id = role_bindings.tenant_id").
		Joins("JOIN roles rb ON rb.id = role_bindings.role_id AND rb.tenant_id = role_bindings.tenant_id")
	if userID != "" {
		query = query.Where("role_bindings.user_id = ?", userID)
	}
	if roleID != "" {
		query = query.Where("role_bindings.role_id = ?", roleID)
	}
	if q != "" {
		like := likePattern(q)
		query = query.Where(`u.display_name LIKE ? ESCAPE '\' OR u.username LIKE ? ESCAPE '\' OR u.email LIKE ? ESCAPE '\' OR a.name LIKE ? ESCAPE '\' OR rb.name LIKE ? ESCAPE '\' OR rb.code LIKE ? ESCAPE '\'`,
			like, like, like, like, like, like)
	}
	// 组织范围同样下推：COUNT 与分页读看到的是同一批可观测绑定。
	if !scope.TenantWide {
		query = bindingScopePredicate(query, scope)
	}
	return query, nil
}

func (r *GormRBACRepository) DeleteBinding(ctx context.Context, id string) error {
	return uow.New(r.store).Change(ctx, "role_binding.delete", []string{id}, func(ctx context.Context) error {
		s, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		return s.Model(&domain.RoleBinding{}).Where("id = ? AND revoked_at IS NULL", id).Update("revoked_at", time.Now().UTC()).Error

	})
}

// --- Role-Permission ---

func (r *GormRBACRepository) GrantPermission(ctx context.Context, tenantID, roleID, permissionID string) error {
	if _, err := tenantForDeclared(ctx, tenantID); err != nil {
		return err
	}
	return uow.New(r.store).Change(ctx, "role_permission.grant", []string{roleID, permissionID}, func(ctx context.Context) error {
		s, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		row := domain.RolePermission{TenantID: tenantID, RoleID: roleID, PermissionID: permissionID, CreatedAt: time.Now().UTC()}
		return s.Create(&row).Error

	})
}

func (r *GormRBACRepository) RevokePermission(ctx context.Context, tenantID, roleID, permissionID string) error {
	if _, err := tenantForDeclared(ctx, tenantID); err != nil {
		return err
	}
	return uow.New(r.store).Change(ctx, "role_permission.revoke", []string{roleID, permissionID}, func(ctx context.Context) error {
		s, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		return s.Where("role_id = ? AND permission_id = ?", roleID, permissionID).Delete(&domain.RolePermission{}).Error

	})
}

func (r *GormRBACRepository) ListRolePermissions(ctx context.Context, roleID string) ([]domain.RolePermission, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var out []domain.RolePermission
	if err := s.Where("role_id = ?", roleID).Limit(ListCap).Find(&out).Error; err != nil {
		return nil, err
	}
	return out, nil
}

// ListRolePermissionIDsByRoles batches the permission-ID read for a page of
// roles into one query so listing roles does not issue one request per role.
func (r *GormRBACRepository) ListRolePermissionIDsByRoles(ctx context.Context, roleIDs []string) (map[string][]string, error) {
	out := make(map[string][]string, len(roleIDs))
	if len(roleIDs) == 0 {
		return out, nil
	}
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var rows []domain.RolePermission
	limit := len(roleIDs) * ListCap
	if err := s.Where("role_id IN ?", roleIDs).
		Order("role_id, permission_id").
		Limit(limit).
		Find(&rows).Error; err != nil {
		return nil, err
	}
	for _, row := range rows {
		out[row.RoleID] = append(out[row.RoleID], row.PermissionID)
	}
	return out, nil
}

// --- Role exclusions (SoD) ---

func (r *GormRBACRepository) CreateRoleExclusion(ctx context.Context, e *domain.RoleExclusion) error {
	if _, err := tenantForDeclared(ctx, e.TenantID); err != nil {
		return err
	}
	if e.ID == "" {
		e.ID = uuid.NewString()
	}
	e.CreatedAt = time.Now().UTC()
	return uow.New(r.store).Change(ctx, "role_exclusion.create", []string{e.ID}, func(ctx context.Context) error {
		s, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		return s.Create(e).Error
	})
}

func (r *GormRBACRepository) ListRoleExclusions(ctx context.Context, tenantID string) ([]domain.RoleExclusion, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var out []domain.RoleExclusion
	if err := s.Where("tenant_id = ?", tenantID).Order("role_a_id, role_b_id").Find(&out).Error; err != nil {
		return nil, err
	}
	return out, nil
}

func (r *GormRBACRepository) DeleteRoleExclusion(ctx context.Context, id string) error {
	return uow.New(r.store).Change(ctx, "role_exclusion.delete", []string{id}, func(ctx context.Context) error {
		s, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		result := s.Where("id = ?", id).Delete(&domain.RoleExclusion{})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			return ErrNotFound
		}
		return nil
	})
}

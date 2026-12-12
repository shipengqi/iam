package repository

import (
	"context"
	"errors"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/membership"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// RBACRepository 提供角色 / 权限点 / 绑定 / 角色-权限关联的租户级 CRUD。
// 所有写操作经 tenantForDeclared 守卫，防止跨租户篡改。
type RBACRepository interface {
	// Roles
	CreateRole(ctx context.Context, role *domain.Role) error
	GetRole(ctx context.Context, id string) (*domain.Role, error)
	ListRoles(ctx context.Context, q string, offset, limit int) ([]domain.Role, int64, error)
	UpdateRole(ctx context.Context, role *domain.Role) error
	DeleteRole(ctx context.Context, id string) error
	// Permissions
	CreatePermission(ctx context.Context, p *domain.Permission) error
	GetPermission(ctx context.Context, id string) (*domain.Permission, error)
	ListPermissions(ctx context.Context, q string, offset, limit int) ([]domain.Permission, int64, error)
	DeletePermission(ctx context.Context, id string) error
	// Bindings
	CreateBinding(ctx context.Context, b *domain.RoleBinding) error
	GetBinding(ctx context.Context, id string) (*domain.RoleBinding, error)
	ListBindings(ctx context.Context, userID string) ([]domain.RoleBinding, error)
	ListBindingsPage(ctx context.Context, userID, roleID, q string, offset, limit int) ([]domain.RoleBinding, int64, error)
	DeleteBinding(ctx context.Context, id string) error
	// Role-Permission
	GrantPermission(ctx context.Context, tenantID, roleID, permissionID string) error
	RevokePermission(ctx context.Context, tenantID, roleID, permissionID string) error
	ListRolePermissions(ctx context.Context, roleID string) ([]domain.RolePermission, error)
	SetRolePermissions(ctx context.Context, tenantID, roleID string, current, target []string, authorize func(context.Context, []string, []string) error) ([]string, int64, error)
	// Role exclusions (SoD)
	CreateRoleExclusion(ctx context.Context, e *domain.RoleExclusion) error
	ListRoleExclusions(ctx context.Context, tenantID string) ([]domain.RoleExclusion, error)
	DeleteRoleExclusion(ctx context.Context, id string) error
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
	return uow.New(r.store).Change(ctx, "rbac_admin_repository.CreateRole", []string{role.ID}, func(ctx context.Context) error {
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
		return s.Create(role).Error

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

func (r *GormRBACRepository) ListRoles(ctx context.Context, q string, offset, limit int) ([]domain.Role, int64, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, 0, err
	}
	query := s.Model(&domain.Role{})
	if q != "" {
		query = query.Where("code LIKE ? OR name LIKE ? OR description LIKE ?", likePattern(q), likePattern(q), likePattern(q))
	}
	var total int64
	if err := query.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var roles []domain.Role
	if err := query.Order("created_at DESC").Offset(offset).Limit(limit).Find(&roles).Error; err != nil {
		return nil, 0, err
	}
	return roles, total, nil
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
	return uow.New(r.store).Change(ctx, "rbac_admin_repository.UpdateRole", []string{role.ID}, func(ctx context.Context) error {
		s, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		role.UpdatedAt = time.Now().UTC()
		return s.Model(&domain.Role{}).Where("id = ? AND tenant_id = ?", role.ID, role.TenantID).
			Updates(map[string]any{
				"code": role.Code, "name": role.Name, "description": role.Description,
				"parent_id": role.ParentID, "updated_at": role.UpdatedAt,
			}).Error

	})
}

func (r *GormRBACRepository) DeleteRole(ctx context.Context, id string) error {
	return uow.New(r.store).Change(ctx, "rbac_admin_repository.DeleteRole", []string{id}, func(ctx context.Context) error {
		s, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		// 软删（roles 有 deleted_at），同时清理该角色的绑定与权限关联。
		now := time.Now().UTC()
		return s.Transaction(func(tx *gorm.DB) error {
			if err := tx.Model(&domain.Role{}).Where("id = ?", id).
				Updates(map[string]any{"deleted_at": now, "updated_at": now}).Error; err != nil {
				return err
			}
			if err := tx.Model(&domain.RoleBinding{}).Where("role_id = ? AND revoked_at IS NULL", id).Update("revoked_at", now).Error; err != nil {
				return err
			}
			return tx.Where("role_id = ?", id).Delete(&domain.RolePermission{}).Error
		})

	})
}

// --- Permissions ---

func (r *GormRBACRepository) CreatePermission(ctx context.Context, p *domain.Permission) error {
	if _, err := tenantForDeclared(ctx, p.TenantID); err != nil {
		return err
	}
	if p.ID == "" {
		p.ID = uuid.NewString()
	}
	return uow.New(r.store).Change(ctx, "rbac_admin_repository.CreatePermission", []string{p.ID}, func(ctx context.Context) error {
		s, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		if p.ID == "" {
			p.ID = uuid.NewString()
		}
		p.CreatedAt = time.Now().UTC()
		return s.Create(p).Error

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

func (r *GormRBACRepository) ListPermissions(ctx context.Context, q string, offset, limit int) ([]domain.Permission, int64, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, 0, err
	}
	query := s.Model(&domain.Permission{})
	if q != "" {
		query = query.Where("code LIKE ? OR resource LIKE ? OR action LIKE ? OR description LIKE ?",
			likePattern(q), likePattern(q), likePattern(q), likePattern(q))
	}
	var total int64
	if err := query.Count(&total).Error; err != nil {
		return nil, 0, err
	}
	var list []domain.Permission
	if err := query.Order("created_at DESC").Offset(offset).Limit(limit).Find(&list).Error; err != nil {
		return nil, 0, err
	}
	return list, total, nil
}

func (r *GormRBACRepository) DeletePermission(ctx context.Context, id string) error {
	return uow.New(r.store).Change(ctx, "rbac_admin_repository.DeletePermission", []string{id}, func(ctx context.Context) error {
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
	return uow.New(r.store).Change(ctx, "rbac_admin_repository.CreateBinding", []string{b.ID, b.UserID, b.RoleID}, func(ctx context.Context) error {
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
					return errors.New("binding: tenant role requires an independent tenant grant")
				}
				b.SourceType = domain.BindingTenant
			} else if role.ScopeType == domain.ScopeOrganization {
				if b.OrgID == "" || (role.OrgID != "" && role.OrgID != b.OrgID) {
					return errors.New("binding: organization role requires its member scope")
				}
				b.SourceType = domain.BindingMembership
			} else {
				return errors.New("binding: unknown role scope")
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
			return tx.Create(b).Error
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

func (r *GormRBACRepository) ListBindings(ctx context.Context, userID string) ([]domain.RoleBinding, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var out []domain.RoleBinding
	query := membership.EffectiveBindings(s).Order("created_at DESC")
	if userID != "" {
		query = query.Where("user_id = ?", userID)
	}
	if err := query.Find(&out).Error; err != nil {
		return nil, err
	}
	return out, nil
}

func (r *GormRBACRepository) ListBindingsPage(ctx context.Context, userID, roleID, q string, offset, limit int) ([]domain.RoleBinding, int64, error) {
	// Count 与 Find 各自构造语句：GORM 的 Count 会改写共享 Statement 的 Selects，
	// 复用同一个句柄会让分页读继承计数的投影。两条语句的谓词与 join 由
	// bindingsPageQuery 统一产生，不会各自漂移。
	countQuery, err := r.bindingsPageQuery(ctx, userID, roleID, q)
	if err != nil {
		return nil, 0, err
	}
	var total int64
	if err := countQuery.Distinct("role_bindings.id").Count(&total).Error; err != nil {
		return nil, 0, err
	}
	listQuery, err := r.bindingsPageQuery(ctx, userID, roleID, q)
	if err != nil {
		return nil, 0, err
	}
	var out []domain.RoleBinding
	if err := listQuery.Distinct("role_bindings.*").Order("role_bindings.created_at DESC").Offset(offset).Limit(limit).Find(&out).Error; err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

// bindingsPageQuery 是分页读的唯一谓词来源。join 只作用于读查询，不改变有效
// 授权的判据：主体集合仍由 EffectiveBindings 决定，join 只补名称用于展示与搜索。
func (r *GormRBACRepository) bindingsPageQuery(ctx context.Context, userID, roleID, q string) (*gorm.DB, error) {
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
		query = query.Where("u.display_name LIKE ? OR u.username LIKE ? OR u.email LIKE ? OR a.name LIKE ? OR rb.name LIKE ? OR rb.code LIKE ?",
			like, like, like, like, like, like)
	}
	return query, nil
}

func (r *GormRBACRepository) DeleteBinding(ctx context.Context, id string) error {
	return uow.New(r.store).Change(ctx, "rbac_admin_repository.DeleteBinding", []string{id}, func(ctx context.Context) error {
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
	return uow.New(r.store).Change(ctx, "rbac_admin_repository.GrantPermission", []string{roleID, permissionID}, func(ctx context.Context) error {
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
	return uow.New(r.store).Change(ctx, "rbac_admin_repository.RevokePermission", []string{roleID, permissionID}, func(ctx context.Context) error {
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
	if err := s.Where("role_id = ?", roleID).Find(&out).Error; err != nil {
		return nil, err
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
	return uow.New(r.store).Change(ctx, "rbac_admin_repository.CreateRoleExclusion", []string{e.ID}, func(ctx context.Context) error {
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
	return uow.New(r.store).Change(ctx, "rbac_admin_repository.DeleteRoleExclusion", []string{id}, func(ctx context.Context) error {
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

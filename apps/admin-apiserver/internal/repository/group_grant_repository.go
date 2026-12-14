package repository

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"gorm.io/gorm"
)

// GroupGrantRepository 是组 → 角色绑定的存储 seam。
// 写口把绑定数据、policy_version 递增与 outbox 放在同一次事务；读口只返回
// 当前有效绑定。引用校验也在写事务内完成，避免检查后状态漂移。
type GroupGrantRepository interface {
	Create(ctx context.Context, binding *domain.GroupRoleBinding) error
	Revoke(ctx context.Context, id string) error
	List(ctx context.Context, groupID string) ([]domain.GroupRoleBinding, error)
	// ListGroups 供绑定选择器和有效授权查询使用；只返回未删除的组。
	ListGroups(ctx context.Context, offset, limit int) ([]domain.SCIMGroup, error)
	// EffectiveRolePermissions 返回角色（含继承链上每一级）携带的权限行。
	// 组绑定把角色授予组内每个成员，因此写路径必须据此校验调用方自身是否
	// 持有同样的权限（权限超集）；只看直接权限会漏掉继承来的能力。
	EffectiveRolePermissions(ctx context.Context, roleID string) ([]domain.Permission, error)
}

type GormGroupGrantRepository struct{ store *db.Store }

func NewGormGroupGrantRepository(store *db.Store) *GormGroupGrantRepository {
	return &GormGroupGrantRepository{store: store}
}

var _ GroupGrantRepository = (*GormGroupGrantRepository)(nil)

func (r *GormGroupGrantRepository) scoped(ctx context.Context) (*gorm.DB, error) {
	if r == nil || r.store == nil {
		return nil, errors.New("group grant: store not configured")
	}
	return db.QueryTenant(ctx, r.store)
}

func (r *GormGroupGrantRepository) Create(ctx context.Context, binding *domain.GroupRoleBinding) error {
	if binding == nil {
		return errors.New("group grant: binding is required")
	}
	if _, err := tenantForDeclared(ctx, binding.TenantID); err != nil {
		return err
	}
	groupID, roleID := strings.TrimSpace(binding.GroupID), strings.TrimSpace(binding.RoleID)
	if groupID == "" || roleID == "" {
		return response.NewAPIError(response.CodeValidation, "group_id and role_id are required", nil)
	}
	return uow.New(r.store).Change(ctx, "group_grant_repository.Create",
		[]string{binding.ID, groupID, roleID}, func(ctx context.Context) error {
			s, err := r.scoped(ctx)
			if err != nil {
				return err
			}
			var group domain.SCIMGroup
			if err := s.Where("id = ? AND deleted_at IS NULL", groupID).First(&group).Error; err != nil {
				return notFoundOrErr(err, "group")
			}
			var role domain.Role
			if err := s.Where("id = ? AND deleted_at IS NULL", roleID).First(&role).Error; err != nil {
				return notFoundOrErr(err, "role")
			}
			if role.ScopeType != domain.ScopeTenant || role.OrgID != "" {
				return response.NewAPIError(response.CodeValidation, "group binding requires a tenant-scope role", nil)
			}
			if strings.EqualFold(role.Code, "superadmin") {
				return response.NewAPIError(response.CodeValidation, "superadmin is reserved for independent platform authorization", nil)
			}
			var existing domain.GroupRoleBinding
			err = s.Where("group_id = ? AND role_id = ? AND revoked_at IS NULL", groupID, roleID).First(&existing).Error
			if err == nil {
				return response.NewAPIError(response.CodeConflict, "group role binding already active", nil)
			}
			if !errors.Is(err, gorm.ErrRecordNotFound) {
				return err
			}
			binding.ID = uuid.NewString()
			binding.GroupID, binding.RoleID = groupID, roleID
			binding.OrgID, binding.Inherit, binding.RevokedAt = "", false, nil
			binding.CreatedAt = time.Now().UTC()
			return s.Create(binding).Error
		})
}

func (r *GormGroupGrantRepository) Revoke(ctx context.Context, id string) error {
	if strings.TrimSpace(id) == "" {
		return response.NewAPIError(response.CodeValidation, "binding id is required", nil)
	}
	return uow.New(r.store).Change(ctx, "group_grant_repository.Revoke", []string{id}, func(ctx context.Context) error {
		s, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		result := s.Model(&domain.GroupRoleBinding{}).
			Where("id = ? AND revoked_at IS NULL", id).
			Update("revoked_at", time.Now().UTC())
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			return ErrNotFound
		}
		return nil
	})
}

func (r *GormGroupGrantRepository) List(ctx context.Context, groupID string) ([]domain.GroupRoleBinding, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	q := s.Where("revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)", time.Now().UTC())
	if groupID != "" {
		q = q.Where("group_id = ?", groupID)
	}
	var out []domain.GroupRoleBinding
	if err := q.Order("created_at DESC").Limit(ListCap).Find(&out).Error; err != nil {
		return nil, err
	}
	return out, nil
}

func (r *GormGroupGrantRepository) ListGroups(ctx context.Context, offset, limit int) ([]domain.SCIMGroup, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var out []domain.SCIMGroup
	if err := s.Where("deleted_at IS NULL").Order("display_name, id").Offset(offset).Limit(limit).Find(&out).Error; err != nil {
		return nil, err
	}
	return out, nil
}

// EffectiveRolePermissions 沿 parent_id 链收集权限。逐级查询而不是递归 CTE：
// 链长由 validateParent 限制在同一范围内，且这里必须对环保持安全。
func (r *GormGroupGrantRepository) EffectiveRolePermissions(ctx context.Context, roleID string) ([]domain.Permission, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	out := []domain.Permission{}
	seen := map[string]bool{}
	for current := strings.TrimSpace(roleID); current != "" && !seen[current]; {
		seen[current] = true
		var role domain.Role
		if err := s.Where("id = ? AND deleted_at IS NULL", current).First(&role).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				// 未知或已删除的角色不携带权限；引用校验在写事务里给出 404。
				return out, nil
			}
			return nil, err
		}
		direct, err := r.directRolePermissions(s, role.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, direct...)
		current = role.ParentID
	}
	return out, nil
}

// directRolePermissions 读角色 → 权限的关联行。两次查询而不是一次 JOIN：
// 租户过滤由 QueryTenant 作用在主表上，JOIN 的 ON 条件里再写一遍容易漏。
func (r *GormGroupGrantRepository) directRolePermissions(s *gorm.DB, roleID string) ([]domain.Permission, error) {
	var links []domain.RolePermission
	if err := s.Where("role_id = ?", roleID).Find(&links).Error; err != nil {
		return nil, err
	}
	if len(links) == 0 {
		return []domain.Permission{}, nil
	}
	ids := make([]string, 0, len(links))
	for _, link := range links {
		ids = append(ids, link.PermissionID)
	}
	var out []domain.Permission
	if err := s.Where("id IN ?", ids).Find(&out).Error; err != nil {
		return nil, err
	}
	return out, nil
}

func notFoundOrErr(err error, entity string) error {
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return response.NewAPIError(response.CodeNotFound, entity+" not found", nil)
	}
	return err
}

// MemoryGroupGrantRepository 是 handler/service 单测用的内存实现；写入不做
// uow（由测试夹具决定是否模拟版本），但保持与 Gorm 实现相同的校验语义。
type MemoryGroupGrantRepository struct {
	bindings    map[string]domain.GroupRoleBinding
	groups      map[string]domain.SCIMGroup
	roles       map[string]domain.Role
	permissions map[string][]domain.Permission
}

func NewMemoryGroupGrantRepository() *MemoryGroupGrantRepository {
	return &MemoryGroupGrantRepository{
		bindings:    map[string]domain.GroupRoleBinding{},
		groups:      map[string]domain.SCIMGroup{},
		roles:       map[string]domain.Role{},
		permissions: map[string][]domain.Permission{},
	}
}

func (r *MemoryGroupGrantRepository) Seed(group domain.SCIMGroup, role domain.Role) {
	r.groups[group.ID] = group
	r.roles[role.ID] = role
}

// SeedRolePermissions 声明角色携带的权限，供权限超集校验的用例使用。
func (r *MemoryGroupGrantRepository) SeedRolePermissions(roleID string, permissions ...domain.Permission) {
	r.permissions[roleID] = permissions
}

// SeedRole 只登记角色（不配组），供继承链用例使用。
func (r *MemoryGroupGrantRepository) SeedRole(role domain.Role) { r.roles[role.ID] = role }

func (r *MemoryGroupGrantRepository) EffectiveRolePermissions(_ context.Context, roleID string) ([]domain.Permission, error) {
	out := []domain.Permission{}
	seen := map[string]bool{}
	for current := roleID; current != "" && !seen[current]; {
		seen[current] = true
		role, ok := r.roles[current]
		if !ok {
			break
		}
		out = append(out, r.permissions[current]...)
		current = role.ParentID
	}
	return out, nil
}

func (r *MemoryGroupGrantRepository) Create(_ context.Context, binding *domain.GroupRoleBinding) error {
	if binding == nil || binding.GroupID == "" || binding.RoleID == "" {
		return response.NewAPIError(response.CodeValidation, "group_id and role_id are required", nil)
	}
	group, ok := r.groups[binding.GroupID]
	if !ok || group.DeletedAt.Valid {
		return response.NewAPIError(response.CodeNotFound, "group not found", nil)
	}
	role, ok := r.roles[binding.RoleID]
	if !ok || role.ScopeType != domain.ScopeTenant || role.OrgID != "" || strings.EqualFold(role.Code, "superadmin") {
		return response.NewAPIError(response.CodeValidation, "group binding requires a tenant-scope role", nil)
	}
	for _, existing := range r.bindings {
		if existing.GroupID == binding.GroupID && existing.RoleID == binding.RoleID && existing.RevokedAt == nil {
			return response.NewAPIError(response.CodeConflict, "group role binding already active", nil)
		}
	}
	binding.ID = uuid.NewString()
	binding.OrgID, binding.Inherit, binding.RevokedAt = "", false, nil
	binding.CreatedAt = time.Now().UTC()
	r.bindings[binding.ID] = *binding
	return nil
}

func (r *MemoryGroupGrantRepository) Revoke(_ context.Context, id string) error {
	binding, ok := r.bindings[id]
	if !ok || binding.RevokedAt != nil {
		return ErrNotFound
	}
	now := time.Now().UTC()
	binding.RevokedAt = &now
	r.bindings[id] = binding
	return nil
}

func (r *MemoryGroupGrantRepository) List(_ context.Context, groupID string) ([]domain.GroupRoleBinding, error) {
	out := make([]domain.GroupRoleBinding, 0, len(r.bindings))
	for _, binding := range r.bindings {
		if binding.RevokedAt != nil || (groupID != "" && binding.GroupID != groupID) {
			continue
		}
		out = append(out, binding)
	}
	return out, nil
}

func (r *MemoryGroupGrantRepository) ListGroups(_ context.Context, offset, limit int) ([]domain.SCIMGroup, error) {
	out := make([]domain.SCIMGroup, 0, len(r.groups))
	for _, group := range r.groups {
		if group.DeletedAt.Valid {
			continue
		}
		out = append(out, group)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if offset >= len(out) {
		return []domain.SCIMGroup{}, nil
	}
	out = out[offset:]
	if limit > 0 && limit < len(out) {
		out = out[:limit]
	}
	return out, nil
}

var _ GroupGrantRepository = (*MemoryGroupGrantRepository)(nil)

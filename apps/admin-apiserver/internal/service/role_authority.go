package service

import (
	"context"
	"errors"
	"strings"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	iamrbac "github.com/iam-platform/iam/packages/go/rbac"
	"gorm.io/gorm"
)

// RoleReader 是 RoleAuthority 对角色定义的最小读取 seam。
type RoleReader interface {
	GetRole(ctx context.Context, id string) (*domain.Role, error)
}

// PermissionBatchReader 是 RoleAuthority 对权限点定义的批量读取 seam。
type PermissionBatchReader interface {
	ListPermissionsByIDs(ctx context.Context, ids []string) ([]domain.Permission, error)
}

// RolePermissionBatchReader 是 RoleAuthority 对角色-权限关联的批量读取 seam。
type RolePermissionBatchReader interface {
	ListRolePermissionIDsByRoles(ctx context.Context, roleIDs []string) (map[string][]string, error)
}

// RoleGrantAuthorizer 供 GroupGrantService 在创建组绑定前校验调用方的租户级权限超集。
type RoleGrantAuthorizer interface {
	AuthorizeTenantWideRoleGrant(ctx context.Context, roleID string) error
}

// RoleAuthority 是角色继承遍历与操作者权限超集判定的唯一深模块：
// 同时服务 RBACAdminService（角色继承变更、增删权限点与授权）与 GroupGrantService
// （组角色绑定的超集校验），消除多处平行的 ParentID 逐级查询与权限超集循环。
type RoleAuthority struct {
	roles     RoleReader
	perms     PermissionBatchReader
	rolePerms RolePermissionBatchReader
	scopes    ScopeResolver
}

func NewRoleAuthority(
	roles RoleReader,
	perms PermissionBatchReader,
	rolePerms RolePermissionBatchReader,
	scopes ScopeResolver,
) *RoleAuthority {
	if scopes == nil {
		panic("service: role authority scope resolver is required")
	}
	return &RoleAuthority{roles: roles, perms: perms, rolePerms: rolePerms, scopes: scopes}
}

// AuthorizePermission 校验操作者是否持有目标权限点，且对租户级角色必须租户级持有。
func (a *RoleAuthority) AuthorizePermission(ctx context.Context, roleScope string, p *domain.Permission) error {
	if a == nil || a.scopes == nil {
		return response.NewAPIError(response.CodeStateUnavailable, "role authority is not configured", nil)
	}
	scope, err := datascope.NewGate(a.scopes).ResolvePermission(
		ctx, p.Code, iamrbac.ActionForPermissionCode(p.Code, p.Action),
	)
	if err != nil {
		return err
	}
	if scope.Empty() {
		return forbidden("cannot grant a permission the operator does not hold")
	}
	if roleScope == domain.ScopeTenant && !scope.TenantWide {
		return forbidden("granting a permission on a tenant-scope role requires tenant-wide authority")
	}
	return nil
}

// PermissionsForRoles 两次批量查询收集一组角色的全部去重权限行：
// 1) ListRolePermissionIDsByRoles 一次查出全部关联的 permission_id；
// 2) ListPermissionsByIDs 一次查出全部权限定义。
// strict 为 true 时，若有已关联的 permission_id 缺失则返回 404（与原逐条 GetPermission 一致）。
func (a *RoleAuthority) PermissionsForRoles(ctx context.Context, roleIDs []string, strict bool) ([]domain.Permission, error) {
	if len(roleIDs) == 0 {
		return []domain.Permission{}, nil
	}
	if a == nil || a.rolePerms == nil || a.perms == nil {
		return nil, response.NewAPIError(response.CodeStateUnavailable, "role authority is not configured", nil)
	}
	byRole, err := a.rolePerms.ListRolePermissionIDsByRoles(ctx, roleIDs)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	uniqueIDs := make([]string, 0)
	for _, roleID := range roleIDs {
		for _, permID := range byRole[roleID] {
			if permID == "" || seen[permID] {
				continue
			}
			seen[permID] = true
			uniqueIDs = append(uniqueIDs, permID)
		}
	}
	if len(uniqueIDs) == 0 {
		return []domain.Permission{}, nil
	}
	perms, err := a.perms.ListPermissionsByIDs(ctx, uniqueIDs)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]domain.Permission, len(perms))
	for _, p := range perms {
		byID[p.ID] = p
	}
	out := make([]domain.Permission, 0, len(uniqueIDs))
	for _, id := range uniqueIDs {
		p, ok := byID[id]
		if !ok {
			if strict {
				return nil, mapNotFound(repository.ErrNotFound, "permission not found")
			}
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

// AuthorizeRolesPermissions 批量加载一组角色携带的权限，并对指定 effect（"allow" 或 "deny"）
// 执行统一的权限超集校验。
func (a *RoleAuthority) AuthorizeRolesPermissions(ctx context.Context, roleScope string, roleIDs []string, effect string) error {
	perms, err := a.PermissionsForRoles(ctx, roleIDs, true)
	if err != nil {
		return err
	}
	for i := range perms {
		if iamrbac.NormalizeEffect(perms[i].Effect) != effect {
			continue
		}
		if err := a.AuthorizePermission(ctx, roleScope, &perms[i]); err != nil {
			return err
		}
	}
	return nil
}

// EffectiveRolePermissions 沿 parent_id 链（带环保护）收集角色及所有祖先角色的有效权限。
// 遇到未知或已删除角色时停止遍历而不报 404，由调用方的写事务负责目标引用校验。
func (a *RoleAuthority) EffectiveRolePermissions(ctx context.Context, roleID string) ([]domain.Permission, error) {
	if a == nil || a.roles == nil {
		return nil, response.NewAPIError(response.CodeStateUnavailable, "role authority is not configured", nil)
	}
	chain := make([]string, 0, 4)
	seen := map[string]bool{}
	for current := strings.TrimSpace(roleID); current != "" && !seen[current]; {
		seen[current] = true
		role, err := a.roles.GetRole(ctx, current)
		if err != nil {
			if errors.Is(err, repository.ErrNotFound) || errors.Is(err, gorm.ErrRecordNotFound) {
				break
			}
			return nil, err
		}
		chain = append(chain, role.ID)
		current = role.ParentID
	}
	return a.PermissionsForRoles(ctx, chain, false)
}

// AuthorizeTenantWideRoleGrant 校验调用方是否租户级持有目标角色（含继承链）的每条 allow 权限。
// deny 权限只削减能力，不要求操作者持有即可挂载。
func (a *RoleAuthority) AuthorizeTenantWideRoleGrant(ctx context.Context, roleID string) error {
	perms, err := a.EffectiveRolePermissions(ctx, roleID)
	if err != nil {
		return err
	}
	for i := range perms {
		if iamrbac.NormalizeEffect(perms[i].Effect) == "deny" {
			continue
		}
		if err := a.AuthorizePermission(ctx, domain.ScopeTenant, &perms[i]); err != nil {
			return err
		}
	}
	return nil
}

var _ RoleGrantAuthorizer = (*RoleAuthority)(nil)

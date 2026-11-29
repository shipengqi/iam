package repository

import (
	"context"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/rbac"
)

// GormPolicyStore 是 rbac.Enforcer 的生产存储适配器。
// 所有查询经 Store.Scoped 注入 tenant_id；为避免 JOIN 后 tenant_id 歧义，
// 采用分表查询 + 内存组装（与 GormStateReader.RolesForUser 同类处理）。
type GormPolicyStore struct {
	store *db.Store
}

func NewGormPolicyStore(store *db.Store) *GormPolicyStore {
	return &GormPolicyStore{store: store}
}

var (
	_ rbac.PolicyStore        = (*GormPolicyStore)(nil)
	_ rbac.OrgTreeStore       = (*GormPolicyStore)(nil)
	_ rbac.RoleHierarchyStore = (*GormPolicyStore)(nil)
	_ rbac.ABACPolicyStore    = (*GormPolicyStore)(nil)
)

// LoadABACPolicies 让同一 Enforcer 同时读取 RBAC 与 ABAC 策略。
func (s *GormPolicyStore) LoadABACPolicies(ctx context.Context, tenantID string) ([]rbac.ABACPolicy, error) {
	return NewGormABACPolicyStore(s.store).LoadABACPolicies(ctx, tenantID)
}

// LoadPolicies 把 role_permissions 关联的权限组装为 rbac.Policy（角色用 code 而非 ID）。
func (s *GormPolicyStore) LoadPolicies(ctx context.Context, tenantID string) ([]rbac.Policy, error) {
	// rbac 端口把 tenantID 作为快照键传入；它只用于校验，查询限定仍由 ctx 注入。
	tenantID, err := tenantForDeclared(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	scoped, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return nil, err
	}
	var links []domain.RolePermission
	if err := scoped.Find(&links).Error; err != nil {
		return nil, err
	}
	if len(links) == 0 {
		return []rbac.Policy{}, nil
	}

	roleIDs := make([]string, 0, len(links))
	permIDs := make([]string, 0, len(links))
	seenRole, seenPerm := map[string]bool{}, map[string]bool{}
	for _, link := range links {
		if !seenRole[link.RoleID] {
			seenRole[link.RoleID] = true
			roleIDs = append(roleIDs, link.RoleID)
		}
		if !seenPerm[link.PermissionID] {
			seenPerm[link.PermissionID] = true
			permIDs = append(permIDs, link.PermissionID)
		}
	}

	roleCodes, err := s.loadRoleCodes(ctx, roleIDs)
	if err != nil {
		return nil, err
	}
	permScoped, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return nil, err
	}
	var perms []domain.Permission
	if err := permScoped.Select("id, resource, action").Where("id IN ?", permIDs).Find(&perms).Error; err != nil {
		return nil, err
	}
	permMap := make(map[string]domain.Permission, len(perms))
	for _, p := range perms {
		permMap[p.ID] = p
	}

	policies := make([]rbac.Policy, 0, len(links))
	for _, link := range links {
		roleCode, ok := roleCodes[link.RoleID]
		perm, ok2 := permMap[link.PermissionID]
		if !ok || !ok2 {
			continue // 软删角色或权限缺失时跳过，fail closed
		}
		policies = append(policies, rbac.Policy{
			TenantID: tenantID, Role: roleCode, Resource: perm.Resource, Action: perm.Action,
		})
	}
	return policies, nil
}

// LoadRoleBindings 加载用户-角色绑定，Role 使用角色 code。
func (s *GormPolicyStore) LoadRoleBindings(ctx context.Context, tenantID string) ([]rbac.RoleBinding, error) {
	tenantID, err := tenantForDeclared(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	scoped, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return nil, err
	}
	var bindings []domain.RoleBinding
	if err := scoped.Find(&bindings).Error; err != nil {
		return nil, err
	}
	if len(bindings) == 0 {
		return []rbac.RoleBinding{}, nil
	}
	roleIDs := make([]string, 0, len(bindings))
	seen := map[string]bool{}
	for _, b := range bindings {
		if !seen[b.RoleID] {
			seen[b.RoleID] = true
			roleIDs = append(roleIDs, b.RoleID)
		}
	}
	roleCodes, err := s.loadRoleCodes(ctx, roleIDs)
	if err != nil {
		return nil, err
	}
	result := make([]rbac.RoleBinding, 0, len(bindings))
	for _, b := range bindings {
		code, ok := roleCodes[b.RoleID]
		if !ok {
			continue
		}
		result = append(result, rbac.RoleBinding{
			TenantID: tenantID, Subject: b.UserID, Role: code,
			OrgID: b.OrgID, Inherit: b.Inherit,
		})
	}
	return result, nil
}

// LoadOrgPaths 加载组织物化路径，供组织树继承判定。
func (s *GormPolicyStore) LoadOrgPaths(ctx context.Context, tenantID string) (map[string]string, error) {
	if _, err := tenantForDeclared(ctx, tenantID); err != nil {
		return nil, err
	}
	scoped, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return nil, err
	}
	var orgs []domain.Org
	if err := scoped.Select("id, path").Find(&orgs).Error; err != nil {
		return nil, err
	}
	paths := make(map[string]string, len(orgs))
	for _, org := range orgs {
		paths[org.ID] = org.Path
	}
	return paths, nil
}

// LoadRoleHierarchy 加载角色继承（子角色 code → 父角色 code）。
func (s *GormPolicyStore) LoadRoleHierarchy(ctx context.Context, tenantID string) (map[string]string, error) {
	if _, err := tenantForDeclared(ctx, tenantID); err != nil {
		return nil, err
	}
	scoped, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return nil, err
	}
	var roles []domain.Role
	if err := scoped.Select("id, code, parent_id").Find(&roles).Error; err != nil {
		return nil, err
	}
	codeByID := make(map[string]string, len(roles))
	for _, role := range roles {
		codeByID[role.ID] = role.Code
	}
	hierarchy := map[string]string{}
	for _, role := range roles {
		if role.ParentID == "" {
			continue
		}
		if parentCode, ok := codeByID[role.ParentID]; ok {
			hierarchy[role.Code] = parentCode
		}
	}
	return hierarchy, nil
}

func (s *GormPolicyStore) loadRoleCodes(ctx context.Context, roleIDs []string) (map[string]string, error) {
	scoped, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return nil, err
	}
	var roles []domain.Role
	if err := scoped.Select("id, code").Where("id IN ?", roleIDs).Find(&roles).Error; err != nil {
		return nil, err
	}
	codes := make(map[string]string, len(roles))
	for _, role := range roles {
		codes[role.ID] = role.Code
	}
	return codes, nil
}

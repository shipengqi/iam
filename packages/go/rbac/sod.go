package rbac

import "github.com/iam-platform/iam/packages/go/domain"

// sodDenied 判断当前主体在请求作用域内是否同时持有互斥角色。
// 直接绑定与角色继承的祖先都算生效角色；任一互斥对命中即拒绝全部权限。
func sodDenied(snap *tenantSnapshot, tenantID, subject, orgID string) bool {
	if len(snap.exclusions) == 0 {
		return false
	}
	hierarchy := snap.roleHierarchy
	if hierarchy == nil {
		hierarchy = NewRoleHierarchy(nil)
	}
	roles := map[string]bool{}
	for _, b := range snap.bindings {
		if b.Subject != subject || b.TenantID != "" && b.TenantID != tenantID {
			continue
		}
		if !bindingApplies(b, orgID, snap.orgPaths) {
			continue
		}
		for role := range effectiveRolesForBinding(b, hierarchy) {
			roles[role] = true
		}
	}
	return exclusionHit(snap.exclusions, tenantID, roles)
}

// BindingConflict 判断在 view 现有绑定之上新增一条绑定后，是否会在任一授权
// 作用域内让主体同时持有互斥角色。判定与 CheckInOrg / ScopeForPolicy 共用
// 同一套绑定作用域、角色继承与互斥规则，避免写侧与运行时语义分叉：
//   - 新绑定与既有绑定必须至少在一个作用域同时生效：租户级绑定（OrgID 为空）
//     作用于所有作用域；组织级绑定只在本组织及 Inherit 时的后代组织生效；
//   - 生效角色包含直接绑定角色和经兼容边继承的祖先；
//   - 只检查新绑定引入的冲突：新绑定自身生效角色之间，或与任一重叠绑定生效
//     角色之间；历史数据里既有的冲突不由无关的新绑定承担。
//
// 返回命中的互斥对（角色 code）与 true。缺组织路径时无法证明祖先关系，按运行时
// 的 fail-closed 口径只认同一组织。
func BindingConflict(view PolicyView, tenantID, subject, role, orgID string, inherit bool) (RoleExclusion, bool) {
	if role == "" || len(view.Exclusions) == 0 {
		return RoleExclusion{}, false
	}
	hierarchy := view.RoleHierarchy
	if hierarchy == nil {
		hierarchy = NewRoleHierarchy(nil)
	}
	candidate := RoleBinding{TenantID: tenantID, Subject: subject, Role: role, OrgID: orgID, Inherit: inherit}
	candidateRoles := effectiveRolesForBinding(candidate, hierarchy)
	if exclusion, ok := exclusionPairWithin(view.Exclusions, tenantID, candidateRoles); ok {
		return exclusion, true
	}
	for _, existing := range view.Bindings {
		if !inTenant(existing.TenantID, tenantID) || existing.Subject != subject {
			continue
		}
		if !bindingScopesOverlap(candidate, existing, view.OrgPaths) {
			continue
		}
		for left := range candidateRoles {
			for right := range effectiveRolesForBinding(existing, hierarchy) {
				if exclusion, ok := exclusionPairBetween(view.Exclusions, tenantID, left, right); ok {
					return exclusion, true
				}
			}
		}
	}
	return RoleExclusion{}, false
}

// effectiveRolesForBinding 返回一条绑定在任意作用域生效时携带的角色集合：
// 直接绑定角色加上经 RoleHierarchy 认可继承的祖先。
func effectiveRolesForBinding(b RoleBinding, hierarchy *RoleHierarchy) map[string]bool {
	roles := map[string]bool{}
	if b.Role == "" {
		return roles
	}
	roles[b.Role] = true
	for _, ancestor := range hierarchy.Ancestors(b.Role) {
		roles[ancestor] = true
	}
	return roles
}

// bindingScopesOverlap 判断两条绑定是否存在共同生效的作用域。
// 租户级绑定与任意作用域重叠；两个组织级绑定只有在同一组织，或一方开启继承
// 且另一方组织落在其子树时才重叠。路径缺失时无法证明祖先关系，按不重叠处理。
func bindingScopesOverlap(a, b RoleBinding, orgPaths map[string]string) bool {
	if a.OrgID == "" || b.OrgID == "" || a.OrgID == b.OrgID {
		return true
	}
	if a.Inherit && orgIsSelfOrDescendant(b.OrgID, a.OrgID, orgPaths) {
		return true
	}
	if b.Inherit && orgIsSelfOrDescendant(a.OrgID, b.OrgID, orgPaths) {
		return true
	}
	return false
}

func orgIsSelfOrDescendant(childID, ancestorID string, orgPaths map[string]string) bool {
	childPath, childOK := orgPaths[childID]
	ancestorPath, ancestorOK := orgPaths[ancestorID]
	if !childOK || !ancestorOK || childPath == "" || ancestorPath == "" {
		return false
	}
	return domain.IsSelfOrDescendant(childPath, ancestorPath)
}

// exclusionHit 判断一组已生效的角色是否同时命中任一互斥对。
// 作用域由调用方给定：SoD 只拒绝命中它的那个作用域，不会被提升为全局拒绝。
// 判定面与数据范围共用这一条规则，避免「CheckInOrg 拒绝、数据范围仍然展开」。
func exclusionHit(exclusions []RoleExclusion, tenantID string, roles map[string]bool) bool {
	_, ok := exclusionPairWithin(exclusions, tenantID, roles)
	return ok
}

func exclusionPairWithin(exclusions []RoleExclusion, tenantID string, roles map[string]bool) (RoleExclusion, bool) {
	if len(exclusions) == 0 || len(roles) == 0 {
		return RoleExclusion{}, false
	}
	for _, exclusion := range exclusions {
		if exclusion.TenantID != "" && exclusion.TenantID != tenantID {
			continue
		}
		if roles[exclusion.RoleA] && roles[exclusion.RoleB] {
			return exclusion, true
		}
	}
	return RoleExclusion{}, false
}

func exclusionPairBetween(exclusions []RoleExclusion, tenantID, left, right string) (RoleExclusion, bool) {
	if len(exclusions) == 0 || left == "" || right == "" {
		return RoleExclusion{}, false
	}
	for _, exclusion := range exclusions {
		if exclusion.TenantID != "" && exclusion.TenantID != tenantID {
			continue
		}
		if left == exclusion.RoleA && right == exclusion.RoleB ||
			left == exclusion.RoleB && right == exclusion.RoleA {
			return exclusion, true
		}
	}
	return RoleExclusion{}, false
}

package rbac

// sodDenied 判断当前主体在请求作用域内是否同时持有互斥角色。
// 直接绑定与角色继承的祖先都算生效角色；任一互斥对命中即拒绝全部权限。
func sodDenied(snap *tenantSnapshot, tenantID, subject, orgID string) bool {
	if len(snap.exclusions) == 0 {
		return false
	}
	roles := map[string]bool{}
	for _, b := range snap.bindings {
		if b.Subject != subject || b.TenantID != "" && b.TenantID != tenantID {
			continue
		}
		if !bindingApplies(b, orgID, snap.orgPaths) {
			continue
		}
		roles[b.Role] = true
		for _, ancestor := range snap.roleHierarchy.Ancestors(b.Role) {
			roles[ancestor] = true
		}
	}
	for _, exclusion := range snap.exclusions {
		if exclusion.TenantID != "" && exclusion.TenantID != tenantID {
			continue
		}
		if roles[exclusion.RoleA] && roles[exclusion.RoleB] {
			return true
		}
	}
	return false
}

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
	return exclusionHit(snap.exclusions, tenantID, roles)
}

// exclusionHit 判断一组已生效的角色是否同时命中任一互斥对。
// 作用域由调用方给定：SoD 只拒绝命中它的那个作用域，不会被提升为全局拒绝。
// 判定面与数据范围共用这一条规则，避免「CheckInOrg 拒绝、数据范围仍然展开」。
func exclusionHit(exclusions []RoleExclusion, tenantID string, roles map[string]bool) bool {
	if len(exclusions) == 0 || len(roles) == 0 {
		return false
	}
	for _, exclusion := range exclusions {
		if exclusion.TenantID != "" && exclusion.TenantID != tenantID {
			continue
		}
		if roles[exclusion.RoleA] && roles[exclusion.RoleB] {
			return true
		}
	}
	return false
}

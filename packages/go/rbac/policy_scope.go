package rbac

import (
	"sort"
	"strings"

	"github.com/iam-platform/iam/packages/go/domain"
)

// SubjectScope is the set of organizations where a subject holds one
// capability. TenantWide comes only from a valid tenant-scoped binding; an
// empty scope is never interpreted as "all rows".
//
// This module shares the projection, effect, hierarchy and binding rules with
// Enforcer. Both the auth-service judgement and the admin-apiserver data scope
// are callers, so a deny row or a renamed permission coordinate cannot behave
// differently on the two sides.
type SubjectScope struct {
	TenantID   string
	TenantWide bool
	Orgs       map[string]bool
	Paths      map[string]string
}

func (s SubjectScope) Allows(orgID string) bool {
	if s.TenantWide {
		return true
	}
	if orgID == "" {
		return false
	}
	return s.Orgs[orgID]
}

func (s SubjectScope) Empty() bool { return !s.TenantWide && len(s.Orgs) == 0 }

func (s SubjectScope) OrgIDs() []string {
	out := make([]string, 0, len(s.Orgs))
	for id := range s.Orgs {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Covers checks the complete proposed organization target, including every
// descendant implied by inherit. A scope that only matches the root of an
// inherited grant cannot authorize the whole subtree.
func (s SubjectScope) Covers(orgID string, inherit bool) bool {
	if s.TenantWide {
		// A tenant-scoped binding covers every subtree without needing a
		// materialized path proof for each descendant.
		return true
	}
	if !s.Allows(orgID) {
		return false
	}
	if !inherit || orgID == "" {
		return true
	}
	base := s.Paths[orgID]
	if base == "" {
		return false
	}
	for id, path := range s.Paths {
		if domain.IsDescendant(path, base) && !s.Allows(id) {
			return false
		}
	}
	return true
}

// ScopeForPolicy derives the executable organization scope for one subject and
// one semantic (resource, action) coordinate from a single consistent policy
// view. Resource is the policy coordinate — the permissions.code projection
// that PolicyFromPermission produces — never an HTTP route template.
//
// The scope is decided one candidate scope at a time, with the rules
// Enforcer.CheckInOrg applies to that same scope:
//   - a binding applies to a scope when it is tenant-level, bound to that
//     organization itself, or bound to a proven ancestor with inherit;
//   - role inheritance follows the validated RoleHierarchy;
//   - a role grants the coordinate when itself or a compatible ancestor has
//     an allow policy;
//   - an explicit deny on any role effective in that scope overrides that
//     scope only — a deny bound to Org B cannot remove a grant that holds in
//     Org A;
//   - a scope whose effective roles hit a role exclusion (SoD) grants
//     nothing, and again only that scope is affected;
//   - tenant-wide scope requires a tenant role with no org and no inheritance.
//
// Missing hierarchy, missing org path or an unknown role fails closed.
func ScopeForPolicy(view PolicyView, tenantID, subject, resource, action string) SubjectScope {
	scope := SubjectScope{TenantID: tenantID, Orgs: map[string]bool{}, Paths: view.OrgPaths}
	if tenantID == "" || subject == "" || strings.TrimSpace(resource) == "" || strings.TrimSpace(action) == "" {
		return scope
	}
	hierarchy := view.RoleHierarchy
	if hierarchy == nil {
		hierarchy = NewRoleHierarchy(nil)
	}
	resource = strings.TrimSpace(resource)
	action = strings.ToLower(strings.TrimSpace(action))

	bindings := make([]RoleBinding, 0, len(view.Bindings))
	for _, b := range view.Bindings {
		if !inTenant(b.TenantID, tenantID) || b.Subject != subject {
			continue
		}
		bindings = append(bindings, b)
	}
	if len(bindings) == 0 {
		return scope
	}

	// allow 与 deny 先按角色归类：效果只在该角色生效的作用域里起作用，
	// 所以坐标匹配与作用域展开必须分开，不能把任一组织上的 deny 直接当成
	// 「任何作用域都拒绝」。
	allows, denies := map[string]bool{}, map[string]bool{}
	for _, p := range view.Policies {
		if !inTenant(p.TenantID, tenantID) {
			continue
		}
		if !MatchResource(p.Resource, resource) || !MatchAction(p.Action, action) {
			continue
		}
		if NormalizeEffect(p.Effect) == "deny" {
			denies[p.Role] = true
			continue
		}
		allows[p.Role] = true
	}
	if len(allows) == 0 {
		return scope
	}

	granted := map[string]bool{}
	tenantGrant := false
	suppressed := false
	for _, orgID := range candidateScopes(bindings, view.OrgPaths) {
		roles := effectiveRolesInScope(bindings, hierarchy, orgID, view.OrgPaths)
		if len(roles) == 0 {
			continue
		}
		blocked := exclusionHit(view.Exclusions, tenantID, roles) || anyRole(roles, denies)
		if orgID == "" {
			tenantGrant = !blocked && anyRole(roles, allows) && tenantWideGranted(bindings, hierarchy, allows)
			continue
		}
		if blocked {
			suppressed = true
			continue
		}
		if anyRole(roles, allows) {
			granted[orgID] = true
		}
	}

	if tenantGrant && suppressed {
		// TenantWide 无法表达「除某个组织外」。当租户作用域成立、但某个组织
		// 作用域被 deny 或 SoD 拒绝时，降级为显式组织集合，否则 Allows 会对
		// 该组织给出与 CheckInOrg 相反的答案。组织树在每次推导时重新读取，
		// 因此新建组织仍会自动纳入。
		tenantGrant = false
		for orgID := range view.OrgPaths {
			if orgID == "" {
				continue
			}
			roles := effectiveRolesInScope(bindings, hierarchy, orgID, view.OrgPaths)
			if len(roles) == 0 || exclusionHit(view.Exclusions, tenantID, roles) || anyRole(roles, denies) {
				continue
			}
			if anyRole(roles, allows) {
				granted[orgID] = true
			}
		}
	}
	if tenantGrant {
		scope.TenantWide = true
		return scope
	}
	scope.Orgs = granted
	return scope
}

// candidateScopes enumerates every scope that could carry a grant: the
// tenant-wide scope when a tenant-level binding exists, each bound
// organization, and the proven descendants of an inherited binding.
// Enumerating candidates from the bindings keeps the walk proportional to the
// subject's own bindings instead of the whole organization tree.
func candidateScopes(bindings []RoleBinding, paths map[string]string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(bindings))
	add := func(orgID string) {
		if seen[orgID] {
			return
		}
		seen[orgID] = true
		out = append(out, orgID)
	}
	for _, b := range bindings {
		if b.OrgID == "" {
			add("")
			continue
		}
		add(b.OrgID)
		if !b.Inherit {
			continue
		}
		base := paths[b.OrgID]
		if base == "" {
			// 没有权威路径就无法证明继承，只有绑定组织本身是候选作用域。
			continue
		}
		for orgID, path := range paths {
			if domain.IsDescendant(path, base) {
				add(orgID)
			}
		}
	}
	// 排序让迭代顺序稳定，判定结果不受 map 遍历顺序影响。
	sort.Strings(out)
	return out
}

// effectiveRolesInScope returns the roles a subject holds in one scope,
// including inherited ancestors. Scope applicability is delegated to
// bindingApplies so the judgement and the data scope cannot drift.
func effectiveRolesInScope(bindings []RoleBinding, hierarchy *RoleHierarchy, orgID string, paths map[string]string) map[string]bool {
	roles := map[string]bool{}
	for _, b := range bindings {
		if !bindingApplies(b, orgID, paths) {
			continue
		}
		if _, ok := hierarchy.Node(b.Role); !ok {
			continue
		}
		roles[b.Role] = true
		for _, ancestor := range hierarchy.Ancestors(b.Role) {
			roles[ancestor] = true
		}
	}
	return roles
}

func anyRole(roles, set map[string]bool) bool {
	for role := range roles {
		if set[role] {
			return true
		}
	}
	return false
}

// tenantWideGranted reports whether an explicitly tenant-scoped role, bound
// without an organization and without inheritance, grants the coordinate.
// TenantWide is the widest data scope, so an organization role bound at tenant
// level only expands through organization scopes.
func tenantWideGranted(bindings []RoleBinding, hierarchy *RoleHierarchy, allows map[string]bool) bool {
	for _, b := range bindings {
		if b.OrgID != "" || b.Inherit {
			continue
		}
		node, ok := hierarchy.Node(b.Role)
		if !ok || node.ScopeType != domain.ScopeTenant {
			continue
		}
		if roleGrants(b.Role, hierarchy, allows) {
			return true
		}
	}
	return false
}

func roleGrants(role string, hierarchy *RoleHierarchy, granting map[string]bool) bool {
	if granting[role] {
		return true
	}
	for _, ancestor := range hierarchy.Ancestors(role) {
		if granting[ancestor] {
			return true
		}
	}
	return false
}

func inTenant(declared, tenantID string) bool {
	return declared == tenantID || declared == ""
}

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
// Rules, in the same order Enforcer applies them:
//   - role inheritance follows the validated RoleHierarchy;
//   - an explicit deny on any effective role overrides all allows;
//   - a role grants the coordinate when itself or a compatible ancestor has
//     an allow policy;
//   - tenant-wide scope requires a tenant role with no org and no inheritance;
//   - an inherited organization grant expands to proven descendants only.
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

	// Direct roles and every compatible ancestor are the roles Casbin's g
	// relation gives the subject. A deny on any of them wins.
	effective := map[string]bool{}
	for _, b := range view.Bindings {
		if !inTenant(b.TenantID, tenantID) || b.Subject != subject {
			continue
		}
		if _, ok := hierarchy.Node(b.Role); !ok {
			continue
		}
		effective[b.Role] = true
		for _, ancestor := range hierarchy.Ancestors(b.Role) {
			effective[ancestor] = true
		}
	}
	if len(effective) == 0 {
		return scope
	}

	granting := map[string]bool{}
	for _, p := range view.Policies {
		if !inTenant(p.TenantID, tenantID) || !effective[p.Role] {
			continue
		}
		if !MatchResource(p.Resource, resource) || !MatchAction(p.Action, action) {
			continue
		}
		if NormalizeEffect(p.Effect) == "deny" {
			return scope
		}
		granting[p.Role] = true
	}
	if len(granting) == 0 {
		return scope
	}

	for _, b := range view.Bindings {
		if !inTenant(b.TenantID, tenantID) || b.Subject != subject || !roleGrants(b.Role, hierarchy, granting) {
			continue
		}
		node, ok := hierarchy.Node(b.Role)
		if !ok {
			continue
		}
		if node.ScopeType == domain.ScopeTenant && strings.TrimSpace(b.OrgID) == "" && !b.Inherit {
			scope.TenantWide = true
			continue
		}
		if node.ScopeType != domain.ScopeOrganization || strings.TrimSpace(b.OrgID) == "" {
			continue
		}
		scope.Orgs[b.OrgID] = true
		if !b.Inherit {
			continue
		}
		base := view.OrgPaths[b.OrgID]
		if base == "" {
			// No authoritative path means inheritance cannot be proven.
			continue
		}
		for orgID, path := range view.OrgPaths {
			if orgID == b.OrgID || domain.IsDescendant(path, base) {
				scope.Orgs[orgID] = true
			}
		}
	}
	return scope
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

// Package datascope derives the executable data scope of an authenticated
// subject from authoritative policy data. Browser headers only select within
// this scope; they never create or widen it.
package datascope

import (
	"context"
	"sort"
	"strings"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/membership"
	"github.com/iam-platform/iam/packages/go/rbac"
)

// Scope is the set of organizations a subject may act on for one action.
// TenantWide comes only from a valid tenant-scoped binding; an empty Scope
// is never interpreted as "all rows".
type Scope struct {
	TenantID   string
	TenantWide bool
	Orgs       map[string]bool
	Paths      map[string]string
}

func (s Scope) Allows(orgID string) bool {
	if s.TenantWide {
		return true
	}
	if orgID == "" {
		return false
	}
	return s.Orgs[orgID]
}

func (s Scope) Empty() bool { return !s.TenantWide && len(s.Orgs) == 0 }

func (s Scope) OrgIDs() []string {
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
func (s Scope) Covers(orgID string, inherit bool) bool {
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

// Resolver reads current effective bindings, role permissions and org paths
// from the owning repository. A suspended or ended membership source, a
// revoked binding or an inconsistent snapshot cannot widen the result.
type Resolver struct{ store *db.Store }

func New(store *db.Store) *Resolver { return &Resolver{store: store} }

// ResolveContext resolves the subject already bound by the auth middleware.
// Missing identity fails closed; it never falls back to request headers.
func (r *Resolver) ResolveContext(ctx context.Context, resource, action string) (Scope, error) {
	subject, ok := domain.UserIDFromContext(ctx)
	if !ok || subject == "" {
		return Scope{}, ErrSubjectMissing
	}
	return r.Resolve(ctx, subject, resource, action)
}

// Resolve builds the scope for subject/resource/action. Role inheritance is
// followed through the shared RoleHierarchy, the same graph the enforcer uses.
func (r *Resolver) Resolve(ctx context.Context, subject, resource, action string) (Scope, error) {
	if r == nil || r.store == nil || subject == "" || resource == "" || action == "" {
		return Scope{}, ErrInvalidInput
	}
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return Scope{}, err
	}
	q, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return Scope{}, err
	}
	var orgs []domain.Org
	if err := q.Select("id, path").Find(&orgs).Error; err != nil {
		return Scope{}, err
	}
	paths := make(map[string]string, len(orgs))
	for _, org := range orgs {
		paths[org.ID] = org.Path
	}
	var roles []domain.Role
	if err := q.Select("id, code, parent_id, scope_type, org_id").Find(&roles).Error; err != nil {
		return Scope{}, err
	}
	rolesByID := make(map[string]domain.Role, len(roles))
	for _, role := range roles {
		rolesByID[role.ID] = role
	}
	var links []domain.RolePermission
	if err := q.Find(&links).Error; err != nil {
		return Scope{}, err
	}
	var perms []domain.Permission
	if err := q.Find(&perms).Error; err != nil {
		return Scope{}, err
	}
	permByID := make(map[string]domain.Permission, len(perms))
	for _, p := range perms {
		permByID[p.ID] = p
	}
	var bindings []domain.RoleBinding
	if err := membership.EffectiveBindings(q).Where("user_id = ?", subject).Find(&bindings).Error; err != nil {
		return Scope{}, err
	}

	granting := map[string]bool{}
	for _, link := range links {
		p, ok := permByID[link.PermissionID]
		if !ok || !rbac.MatchResource(p.Resource, resource) || !rbac.MatchAction(p.Action, action) {
			continue
		}
		if role, ok := rolesByID[link.RoleID]; ok {
			granting[role.Code] = true
		}
	}
	nodes := make([]rbac.RoleNode, 0, len(roles))
	for _, role := range roles {
		nodes = append(nodes, rbac.RoleNode{
			ID: role.ID, Code: role.Code, ParentID: role.ParentID,
			ScopeType: role.ScopeType, OrgID: role.OrgID,
		})
	}
	hierarchy := rbac.NewRoleHierarchy(nodes)

	scope := Scope{TenantID: tenantID, Orgs: map[string]bool{}, Paths: paths}
	for _, binding := range bindings {
		role, ok := rolesByID[binding.RoleID]
		if !ok || !roleGrants(role, hierarchy, granting) {
			continue
		}
		if role.ScopeType == domain.ScopeTenant && binding.SourceType == domain.BindingTenant &&
			strings.TrimSpace(binding.OrgID) == "" && binding.MembershipID == nil && !binding.Inherit {
			scope.TenantWide = true
			continue
		}
		if role.ScopeType != domain.ScopeOrganization || strings.TrimSpace(binding.OrgID) == "" {
			continue
		}
		scope.Orgs[binding.OrgID] = true
		if binding.Inherit {
			base := paths[binding.OrgID]
			if base == "" {
				// No authoritative path means inheritance cannot be proven.
				continue
			}
			for orgID, path := range paths {
				if orgID == binding.OrgID || domain.IsDescendant(path, base) {
					scope.Orgs[orgID] = true
				}
			}
		}
	}
	return scope, nil
}

// roleGrants reads the same validated graph as the enforcer: the role itself
// or one of its compatible ancestors must carry the permission.
func roleGrants(role domain.Role, hierarchy *rbac.RoleHierarchy, granting map[string]bool) bool {
	if granting[role.Code] {
		return true
	}
	for _, ancestor := range hierarchy.Ancestors(role.Code) {
		if granting[ancestor] {
			return true
		}
	}
	return false
}

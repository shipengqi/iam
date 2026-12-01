package rbac

import (
	"github.com/casbin/casbin/v2/util"
	"github.com/iam-platform/iam/packages/go/domain"
	"strings"
)

// Scope is an executable resource scope. Zero/unknown scope is empty. orgPaths
// must come from the owning backend, never from browser attributes.
type Scope struct {
	TenantID string
	Type     string
	OrgID    string
	Inherit  bool
}

func (s Scope) Valid() bool {
	return s.TenantID != "" && ((s.Type == domain.ScopeTenant && s.OrgID == "" && !s.Inherit) || (s.Type == domain.ScopeOrganization && s.OrgID != ""))
}

func (s Scope) Allows(tenantID, orgID string, orgPaths map[string]string) bool {
	if !s.Valid() || s.TenantID != tenantID {
		return false
	}
	if s.Type == domain.ScopeTenant {
		return true
	}
	if orgID == "" {
		return false
	}
	if s.OrgID == orgID {
		return true
	}
	bound, ok := orgPaths[s.OrgID]
	target, targetOK := orgPaths[orgID]
	return s.Inherit && ok && targetOK && bound != "" && isSelfOrDescendant(target, bound)
}

// Contains checks the entire proposed scope, including descendant inheritance.
func (s Scope) Contains(target Scope, paths map[string]string) bool {
	if !target.Valid() || !s.Allows(target.TenantID, target.OrgID, paths) {
		return false
	}
	if s.Type == domain.ScopeTenant {
		return true
	}
	return target.Type == domain.ScopeOrganization && (!target.Inherit || s.Inherit)
}

// DelegationAllows evaluates a role/scope pair from ONE catalog entry. Calling
// code must separately establish the grant/revoke action and target membership.
func DelegationAllows(entry domain.RoleDelegation, roleID string, target Scope, paths map[string]string) bool {
	return entry.RoleID == roleID && (Scope{TenantID: entry.TenantID, Type: entry.ScopeType, OrgID: entry.OrgID, Inherit: entry.Inherit}).Contains(target, paths)
}

// ScopedPermission keeps the action and its resource scope from one grant
// together. A union checks each whole pair; it cannot borrow another action's
// scope (for example, member-read scope cannot authorize a password reset).
type ScopedPermission struct {
	Resource string
	Action   string
	Scope    Scope
}

func (p ScopedPermission) Allows(resource, action, tenantID, orgID string, paths map[string]string) bool {
	return p.Resource != "" && resource != "" && action != "" && MatchResource(p.Resource, resource) && MatchAction(p.Action, action) && p.Scope.Allows(tenantID, orgID, paths)
}

// MatchResource / MatchAction are the shared pattern matchers used by both
// policy evaluation and data-scope derivation. Keeping one implementation
// prevents a permission from granting an action in the policy engine while its
// repository scope resolves a different set of rows.
func MatchResource(pattern, resource string) bool {
	return pattern != "" && resource != "" && util.KeyMatch2(resource, pattern)
}

func MatchAction(pattern, action string) bool {
	return pattern != "" && action != "" && (pattern == "*" || strings.EqualFold(pattern, action))
}

package service

import (
	"context"
	"strings"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/rbac"
)

// The data-scope judgement and the authorize middleware must use the same
// policy coordinate. Route IDs are the single declaration of that coordinate;
// HTTP templates are never the policy object.
const (
	AssignRoute      = "addMembership"
	ReplaceOrgsRoute = "setUserOrgs"
)

// ScopeResolver derives the authoritative scope for an authenticated subject.
// *datascope.Resolver is the production implementation.
type ScopeResolver = datascope.ScopeResolver

// DelegationCatalog is the B2 role/scope paired catalog. Storage invariants
// (effective source binding, complete scope containment) live in the repository.
type DelegationCatalog interface {
	Create(ctx context.Context, e *domain.RoleDelegation) error
	Get(ctx context.Context, id string) (*domain.RoleDelegation, error)
	ForUser(ctx context.Context, userID string) ([]domain.RoleDelegation, error)
	Revoke(ctx context.Context, id string) error
}

// DelegationInput publishes one role/scope pair. It never confers the target
// role itself and never creates or widens the source binding's authority.
type DelegationInput struct {
	DelegateBindingID string `json:"delegate_binding_id"`
	RoleID            string `json:"role_id"`
	ScopeType         string `json:"scope_type"`
	OrgID             string `json:"org_id"`
	Inherit           bool   `json:"inherit"`
}

func forbidden(msg string) error {
	return response.NewAPIError(response.CodeForbidden, msg, nil)
}

func scopeFailure(err error) error {
	return datascope.MapError(err)
}

// resolveScope fails closed when the authoritative state cannot be read.
func (s *RBACAdminService) resolveScope(ctx context.Context, resource, action string) (datascope.Scope, error) {
	return datascope.NewGate(s.scopes).ResolvePermission(ctx, resource, action)
}

// resolveRouteScope derives the scope from the permission coordinate declared
// on one contract route via the shared datascope.Gate.
func resolveRouteScope(ctx context.Context, resolver ScopeResolver, routeID string) (datascope.Scope, error) {
	return datascope.NewGate(resolver).ResolveRoute(ctx, routeID)
}

func (s *RBACAdminService) resolveRouteScope(ctx context.Context, routeID string) (datascope.Scope, error) {
	return resolveRouteScope(ctx, s.scopes, routeID)
}

func subjectOf(ctx context.Context) (string, error) {
	subject, ok := domain.UserIDFromContext(ctx)
	if !ok || strings.TrimSpace(subject) == "" {
		return "", forbidden("authenticated subject is missing")
	}
	return subject, nil
}

// PublishDelegation requires the caller to have the publish action in the
// complete target scope. The repository separately proves the source binding
// is effective and contains the target; a delegator cannot publish a scope it
// does not itself hold.
func (s *RBACAdminService) PublishDelegation(ctx context.Context, in DelegationInput) (*domain.RoleDelegation, error) {
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return nil, err
	}
	subject, err := subjectOf(ctx)
	if err != nil {
		return nil, err
	}
	scope, err := s.resolveRouteScope(ctx, "publishDelegation")
	if err != nil {
		return nil, err
	}
	target := rbac.Scope{TenantID: tenantID, Type: in.ScopeType, OrgID: in.OrgID, Inherit: in.Inherit}
	if !target.Valid() {
		return nil, errValidation("invalid delegation role scope")
	}
	if !coversScope(scope, target) {
		return nil, forbidden("delegation target exceeds authorized scope")
	}
	binding, err := s.repo.GetBinding(ctx, in.DelegateBindingID)
	if err != nil {
		return nil, mapNotFound(err, "binding not found")
	}
	if binding.TenantID != tenantID || binding.UserID != subject {
		return nil, forbidden("delegate source belongs to another subject")
	}
	role, err := s.repo.GetRole(ctx, in.RoleID)
	if err != nil {
		return nil, mapNotFound(err, "role not found")
	}
	if role.TenantID != tenantID || strings.EqualFold(role.Code, "superadmin") {
		return nil, forbidden("delegation role is not delegable")
	}
	e := &domain.RoleDelegation{
		TenantID: tenantID, DelegateBindingID: in.DelegateBindingID,
		RoleID: in.RoleID, ScopeType: in.ScopeType, OrgID: in.OrgID, Inherit: in.Inherit,
	}
	if err := s.catalog.Create(ctx, e); err != nil {
		if err == repository.ErrDelegationScope || strings.Contains(err.Error(), "delegation:") {
			return nil, errValidation("delegation source does not contain the complete target scope")
		}
		return nil, mapNotFound(err, "delegation reference not found")
	}
	return e, nil
}

// RevokeDelegation rechecks the entry's target scope before removing it.
func (s *RBACAdminService) RevokeDelegation(ctx context.Context, id string) error {
	scope, err := s.resolveRouteScope(ctx, "revokeDelegation")
	if err != nil {
		return err
	}
	e, err := s.catalog.Get(ctx, id)
	if err != nil {
		return mapNotFound(err, "delegation not found")
	}
	if !scope.TenantWide && !coversScope(scope, rbac.Scope{
		TenantID: e.TenantID, Type: e.ScopeType, OrgID: e.OrgID, Inherit: e.Inherit,
	}) {
		return forbidden("delegation target exceeds authorized scope")
	}
	return s.catalog.Revoke(ctx, id)
}

// ListDelegations only returns the caller's own entries inside the read scope.
func (s *RBACAdminService) ListDelegations(ctx context.Context) ([]domain.RoleDelegation, error) {
	subject, err := subjectOf(ctx)
	if err != nil {
		return nil, err
	}
	scope, err := s.resolveRouteScope(ctx, "listDelegations")
	if err != nil {
		return nil, err
	}
	entries, err := s.catalog.ForUser(ctx, subject)
	if err != nil {
		return nil, err
	}
	out := make([]domain.RoleDelegation, 0, len(entries))
	for _, e := range entries {
		if scope.TenantWide || (e.ScopeType == domain.ScopeOrganization && scope.Allows(e.OrgID)) {
			out = append(out, e)
		}
	}
	return out, nil
}

// coversScope applies one authoritative datascope to an rbac.Scope target,
// including all descendants of an inherited organization grant.
func coversScope(scope datascope.Scope, target rbac.Scope) bool {
	if !target.Valid() || target.TenantID != scope.TenantID {
		return false
	}
	if target.Type == domain.ScopeTenant {
		return scope.TenantWide
	}
	return scope.Covers(target.OrgID, target.Inherit)
}

// preAuthorizeBindingScope 在查询任何被引用实体之前先校验调用方的路由与目标作用域权限，
// 防止无权限或跨组织调用方通过 404/409 枚举租户内的用户、角色或组织。
func (s *RBACAdminService) preAuthorizeBindingScope(ctx context.Context, tenantID, orgID string, inherit bool) error {
	if _, err := subjectOf(ctx); err != nil {
		return err
	}
	scope, err := s.resolveRouteScope(ctx, "createBinding")
	if err != nil {
		return err
	}
	if scope.TenantWide {
		return nil
	}
	if strings.TrimSpace(orgID) == "" {
		return forbidden("binding target exceeds authorized scope")
	}
	target := rbac.Scope{TenantID: tenantID, Type: domain.ScopeOrganization, OrgID: orgID, Inherit: inherit}
	if !target.Valid() || !coversScope(scope, target) {
		return forbidden("binding target exceeds authorized scope")
	}
	return nil
}

// authorizeBinding applies the same action scope and paired catalog check to
// granting and revoking, including self-targets and tenant-scoped bindings.
func (s *RBACAdminService) authorizeBinding(ctx context.Context, action, roleID, orgID string, inherit bool) error {
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return err
	}
	subject, err := subjectOf(ctx)
	if err != nil {
		return err
	}
	routeID := "createBinding"
	if action == "delete" {
		routeID = "deleteBinding"
	}
	scope, err := s.resolveRouteScope(ctx, routeID)
	if err != nil {
		return err
	}
	role, err := s.repo.GetRole(ctx, roleID)
	if err != nil {
		return mapNotFound(err, "role not found")
	}
	if role.TenantID != tenantID {
		return repository.ErrTenantMismatch
	}
	target := rbac.Scope{TenantID: tenantID, Type: role.ScopeType, OrgID: orgID, Inherit: inherit}
	if !target.Valid() {
		return errValidation("binding target is not a valid role scope")
	}
	if !coversScope(scope, target) {
		return forbidden("binding target exceeds authorized scope")
	}
	// A tenant-root manager may publish catalog entries and therefore does not
	// need a second copy of the same authority as a catalog entry.
	if scope.TenantWide {
		return nil
	}
	entries, err := s.catalog.ForUser(ctx, subject)
	if err != nil {
		return scopeFailure(err)
	}
	for _, e := range entries {
		if rbac.DelegationAllows(e, roleID, target, scope.Paths) {
			return nil
		}
	}
	return forbidden("role is not in the caller's delegation catalog for this complete scope")
}

// authorizeRoleRoute keeps role definitions, inheritance and permission sets
// on the tenant side. Business use of a role never implies the right to change
// it. routeID supplies the declared semantic permission coordinate.
func (s *RBACAdminService) authorizeRoleRoute(ctx context.Context, routeID string) error {
	scope, err := s.resolveRouteScope(ctx, routeID)
	if err != nil {
		return err
	}
	if !scope.TenantWide {
		return forbidden("role maintenance requires tenant-wide management scope")
	}
	return nil
}

// validateParent loads the proposed chain and lets RoleHierarchy apply the
// one ADR-0003 rule to every edge, including cycles. Organization roles can
// never inherit tenant capabilities, on write or at enforcement time.
//
// Setting parent_id also attaches the ancestor chain's allow permissions to the
// child role, and detaching an existing parent can lift ancestor deny rules;
// both must satisfy the same operator permission-superset rule as explicit
// GrantPermission / RevokePermission.
func (s *RBACAdminService) validateParent(ctx context.Context, tenantID string, role *domain.Role, previousParentID string) error {
	newAncestors := map[string]bool{}
	if strings.TrimSpace(role.ParentID) != "" {
		nodes := []rbac.RoleNode{{
			ID: role.ID, Code: role.Code, ParentID: role.ParentID,
			ScopeType: role.ScopeType, OrgID: role.OrgID,
		}}
		seen := map[string]bool{role.ID: true}
		for current := role.ParentID; current != "" && !seen[current]; {
			parent, err := s.repo.GetRole(ctx, current)
			if err != nil {
				return mapNotFound(err, "parent role not found")
			}
			if parent.TenantID != tenantID {
				return repository.ErrTenantMismatch
			}
			nodes = append(nodes, rbac.RoleNode{
				ID: parent.ID, Code: parent.Code, ParentID: parent.ParentID,
				ScopeType: parent.ScopeType, OrgID: parent.OrgID,
			})
			seen[parent.ID] = true
			newAncestors[parent.ID] = true
			current = parent.ParentID
		}
		hierarchy := rbac.NewRoleHierarchy(nodes)
		if cycle := hierarchy.DetectCycle(); cycle != "" {
			return errValidation("role inheritance cycle: " + cycle)
		}
		for i := 0; i+1 < len(nodes); i++ {
			child, parent := nodes[i], nodes[i+1]
			if rbac.Compatible(child, parent) {
				continue
			}
			if child.ScopeType != parent.ScopeType {
				return errValidation("role inheritance must keep the same scope type")
			}
			return errValidation("role inheritance must keep the same organization scope")
		}
		if err := s.authorizeInheritedPermissions(ctx, role.ScopeType, nodes[1:], "allow"); err != nil {
			return err
		}
	}

	if prev := strings.TrimSpace(previousParentID); prev != "" && prev != strings.TrimSpace(role.ParentID) {
		var detached []rbac.RoleNode
		seen := map[string]bool{role.ID: true}
		for current := prev; current != "" && !seen[current]; {
			parent, err := s.repo.GetRole(ctx, current)
			if err != nil {
				// 历史父角色可能已被软删，无法再提供 deny 约束。
				break
			}
			if parent.TenantID != tenantID {
				break
			}
			seen[parent.ID] = true
			if !newAncestors[parent.ID] {
				detached = append(detached, rbac.RoleNode{ID: parent.ID, ScopeType: parent.ScopeType})
			}
			current = parent.ParentID
		}
		if err := s.authorizeInheritedPermissions(ctx, role.ScopeType, detached, "deny"); err != nil {
			return err
		}
	}
	return nil
}

func (s *RBACAdminService) authorizeInheritedPermissions(ctx context.Context, roleScope string, ancestors []rbac.RoleNode, effect string) error {
	checked := map[string]bool{}
	for _, anc := range ancestors {
		links, err := s.repo.ListRolePermissions(ctx, anc.ID)
		if err != nil {
			return err
		}
		for _, link := range links {
			if checked[link.PermissionID] {
				continue
			}
			checked[link.PermissionID] = true
			p, err := s.repo.GetPermission(ctx, link.PermissionID)
			if err != nil {
				return mapNotFound(err, "permission not found")
			}
			if rbac.NormalizeEffect(p.Effect) != effect {
				continue
			}
			if err := s.authorizePermissionAuthority(ctx, roleScope, p); err != nil {
				return err
			}
		}
	}
	return nil
}

// authorizePermissionAuthority is the single permission-superset gate shared by
// GrantPermission, RevokePermission (for deny rows), DeletePermission (for deny
// rows), and role inheritance changes.
func (s *RBACAdminService) authorizePermissionAuthority(ctx context.Context, roleScope string, p *domain.Permission) error {
	scope, err := s.resolveScope(ctx, p.Code, rbac.ActionForPermissionCode(p.Code, p.Action))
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

// authorizePermissionGrant caps the permission set a role maintainer may add:
// they must hold a matching permission themselves, and when the target role is
// tenant-scoped they must hold it tenant-wide.
//
// The second half matters because a tenant-scope role is inherited by every
// organization: an operator who holds P only inside Org A could otherwise
// attach P to a tenant-scope role and hand P to the whole tenant. The
// coordinate is the permission row's own code/action — the same one the
// enforcer projects — so a grant cannot be authorized on a different one.
func (s *RBACAdminService) authorizePermissionGrant(ctx context.Context, roleID, permissionID string) error {
	role, err := s.repo.GetRole(ctx, roleID)
	if err != nil {
		return mapNotFound(err, "role not found")
	}
	p, err := s.repo.GetPermission(ctx, permissionID)
	if err != nil {
		return mapNotFound(err, "permission not found")
	}
	return s.authorizePermissionAuthority(ctx, role.ScopeType, p)
}

// authorizePermissionRevoke only gates deny rows. Removing an allow row takes
// capability away and is always safe; removing a deny row puts an explicitly
// forbidden capability back, so it needs exactly the authority a grant needs.
func (s *RBACAdminService) authorizePermissionRevoke(ctx context.Context, roleID, permissionID string) error {
	p, err := s.repo.GetPermission(ctx, permissionID)
	if err != nil {
		return mapNotFound(err, "permission not found")
	}
	if rbac.NormalizeEffect(p.Effect) != "deny" {
		return nil
	}
	return s.authorizePermissionGrant(ctx, roleID, permissionID)
}

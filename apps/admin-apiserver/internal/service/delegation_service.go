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

// Resource templates used by the D2 orchestration layer. Route middleware
// checks the caller's action on the same templates; these helpers derive the
// executable data scope for that action from authoritative bindings.
const (
	BindingResource     = "/api/v1/role-bindings"
	DelegationResource  = "/api/v1/role-delegations"
	RoleResource        = "/api/v1/roles"
	RolePermResource    = "/api/v1/roles/:id/permissions"
	AssignResource      = "/api/v1/users/:id/memberships"
	ReplaceOrgsResource = "/api/v1/users/:id/orgs"
)

// ScopeResolver derives the authoritative scope for an authenticated subject.
// *datascope.Resolver is the production implementation.
type ScopeResolver interface {
	ResolveContext(ctx context.Context, resource, action string) (datascope.Scope, error)
	Resolve(ctx context.Context, subject, resource, action string) (datascope.Scope, error)
}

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
	return response.NewAPIError(response.CodeStateUnavailable, "authoritative delegation state is unavailable", nil)
}

// UseDelegation installs the D2 authoritative checks. Production must call
// this; a service without delegation dependencies keeps the pre-D2 behavior
// for direct unit-test callers only.
func (s *RBACAdminService) UseDelegation(scopes ScopeResolver, catalog DelegationCatalog) {
	s.scopes, s.catalog = scopes, catalog
}

// resolveScope fails closed when the authoritative state cannot be read.
func (s *RBACAdminService) resolveScope(ctx context.Context, resource, action string) (datascope.Scope, error) {
	if s.scopes == nil {
		return datascope.Scope{}, scopeFailure(nil)
	}
	scope, err := s.scopes.ResolveContext(ctx, resource, action)
	if err != nil {
		return datascope.Scope{}, scopeFailure(err)
	}
	return scope, nil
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
	if s.catalog == nil {
		return nil, scopeFailure(nil)
	}
	scope, err := s.resolveScope(ctx, DelegationResource, "post")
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
		return nil, err
	}
	if binding.TenantID != tenantID || binding.UserID != subject {
		return nil, forbidden("delegate source belongs to another subject")
	}
	role, err := s.repo.GetRole(ctx, in.RoleID)
	if err != nil {
		return nil, err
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
		return nil, err
	}
	return e, nil
}

// RevokeDelegation rechecks the entry's target scope before removing it.
func (s *RBACAdminService) RevokeDelegation(ctx context.Context, id string) error {
	if s.catalog == nil {
		return scopeFailure(nil)
	}
	scope, err := s.resolveScope(ctx, DelegationResource, "delete")
	if err != nil {
		return err
	}
	e, err := s.catalog.Get(ctx, id)
	if err != nil {
		return err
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
	if s.catalog == nil {
		return nil, scopeFailure(nil)
	}
	subject, err := subjectOf(ctx)
	if err != nil {
		return nil, err
	}
	scope, err := s.resolveScope(ctx, DelegationResource, "get")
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

// authorizeBinding applies the same action scope and paired catalog check to
// granting and revoking, including self-targets and tenant-scoped bindings.
func (s *RBACAdminService) authorizeBinding(ctx context.Context, action, roleID, orgID string, inherit bool) error {
	if s.scopes == nil || s.catalog == nil {
		return nil
	}
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return err
	}
	subject, err := subjectOf(ctx)
	if err != nil {
		return err
	}
	scope, err := s.resolveScope(ctx, BindingResource, action)
	if err != nil {
		return err
	}
	role, err := s.repo.GetRole(ctx, roleID)
	if err != nil {
		return err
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

// authorizeRoleMaintenance keeps role definitions, inheritance and permission
// sets on the tenant side. Business use of a role never implies the right to
// change it.
func (s *RBACAdminService) authorizeRoleMaintenance(ctx context.Context, resource, action string) error {
	if s.scopes == nil {
		return nil
	}
	scope, err := s.resolveScope(ctx, resource, action)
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
func (s *RBACAdminService) validateParent(ctx context.Context, tenantID string, role *domain.Role) error {
	if strings.TrimSpace(role.ParentID) == "" {
		return nil
	}
	nodes := []rbac.RoleNode{{
		ID: role.ID, Code: role.Code, ParentID: role.ParentID,
		ScopeType: role.ScopeType, OrgID: role.OrgID,
	}}
	seen := map[string]bool{role.ID: true}
	for current := role.ParentID; current != "" && !seen[current]; {
		parent, err := s.repo.GetRole(ctx, current)
		if err != nil {
			return err
		}
		if parent.TenantID != tenantID {
			return repository.ErrTenantMismatch
		}
		nodes = append(nodes, rbac.RoleNode{
			ID: parent.ID, Code: parent.Code, ParentID: parent.ParentID,
			ScopeType: parent.ScopeType, OrgID: parent.OrgID,
		})
		seen[parent.ID] = true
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
	return nil
}

// authorizePermissionGrant caps the permission set a role maintainer may add:
// they must hold a matching permission themselves. Revocation is always safe
// and only needs tenant-wide maintenance scope.
func (s *RBACAdminService) authorizePermissionGrant(ctx context.Context, permissionID string) error {
	if s.scopes == nil {
		return nil
	}
	p, err := s.repo.GetPermission(ctx, permissionID)
	if err != nil {
		return err
	}
	scope, err := s.resolveScope(ctx, p.Resource, strings.ToLower(p.Action))
	if err != nil {
		return err
	}
	if scope.Empty() && !scope.TenantWide {
		return forbidden("cannot grant a permission the operator does not hold")
	}
	return nil
}

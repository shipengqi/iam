package service_test

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
)

// narrowRoleAuthorityStub 只实现 RoleAuthority 所需的三个 1-方法窄 seam，
// 证明无需再为角色继承与超集校验编写 21 方法的 panic 替身。
type narrowRoleAuthorityStub struct {
	roles          map[string]domain.Role
	perms          map[string]domain.Permission
	rolePerms      map[string][]string
	linkBatchCalls int
	permBatchCalls int
}

func (s *narrowRoleAuthorityStub) GetRole(_ context.Context, id string) (*domain.Role, error) {
	r, ok := s.roles[id]
	if !ok {
		return nil, repository.ErrNotFound
	}
	return &r, nil
}

func (s *narrowRoleAuthorityStub) ListRolePermissionIDsByRoles(_ context.Context, roleIDs []string) (map[string][]string, error) {
	s.linkBatchCalls++
	out := make(map[string][]string, len(roleIDs))
	for _, id := range roleIDs {
		out[id] = append([]string(nil), s.rolePerms[id]...)
	}
	return out, nil
}

func (s *narrowRoleAuthorityStub) ListPermissionsByIDs(_ context.Context, ids []string) ([]domain.Permission, error) {
	s.permBatchCalls++
	out := make([]domain.Permission, 0, len(ids))
	for _, id := range ids {
		if p, ok := s.perms[id]; ok {
			out = append(out, p)
		}
	}
	return out, nil
}

func TestRoleAuthorityBatchesAncestorPermissionsAndHandlesCycles(t *testing.T) {
	stub := &narrowRoleAuthorityStub{
		roles: map[string]domain.Role{
			"child":  {ID: "child", TenantID: "t1", ScopeType: domain.ScopeTenant, ParentID: "parent"},
			"parent": {ID: "parent", TenantID: "t1", ScopeType: domain.ScopeTenant, ParentID: "grand"},
			"grand":  {ID: "grand", TenantID: "t1", ScopeType: domain.ScopeTenant, ParentID: "child"}, // cycle guard
		},
		perms: map[string]domain.Permission{
			"p_read":   {ID: "p_read", TenantID: "t1", Code: "user:read", Action: "read", Effect: "allow"},
			"p_delete": {ID: "p_delete", TenantID: "t1", Code: "user:delete", Action: "delete", Effect: "allow"},
			"p_deny":   {ID: "p_deny", TenantID: "t1", Code: "audit:read", Action: "read", Effect: "deny"},
		},
		rolePerms: map[string][]string{
			"child":  {"p_read"},
			"parent": {"p_read", "p_delete"}, // duplicate p_read across levels
			"grand":  {"p_deny"},
		},
	}

	// 只持有 user:read：应因继承链上的 user:delete 拒绝，且整条 3 级链只发 1+1 次批量查询。
	auth := service.NewRoleAuthority(stub, stub, stub, tenantWideGroupManager("user:read"))
	err := auth.AuthorizeTenantWideRoleGrant(grantCtx(), "child")
	assertForbidden(t, err)
	if stub.linkBatchCalls != 1 || stub.permBatchCalls != 1 {
		t.Fatalf("batch calls = (%d, %d), want (1, 1)", stub.linkBatchCalls, stub.permBatchCalls)
	}

	// 同时持有 user:read 与 user:delete：deny 权限跳过，放行。
	authFull := service.NewRoleAuthority(stub, stub, stub, tenantWideGroupManager("user:read", "user:delete"))
	if err := authFull.AuthorizeTenantWideRoleGrant(grantCtx(), "child"); err != nil {
		t.Fatalf("full superset must be accepted: %v", err)
	}
}

func TestRoleAuthorityAuthorizeRolesPermissionsEnforcesOrgVsTenantScope(t *testing.T) {
	stub := &narrowRoleAuthorityStub{
		perms: map[string]domain.Permission{
			"p_read": {ID: "p_read", TenantID: "t1", Code: "user:read", Action: "read", Effect: "allow"},
		},
		rolePerms: map[string][]string{
			"r1": {"p_read"},
		},
	}
	orgOnly := &grantScopes{orgs: map[string]map[string]bool{"user:read": {"org_a": true}}}
	auth := service.NewRoleAuthority(stub, stub, stub, orgOnly)

	// 组织级角色允许组织级持有者操作，租户级角色必须租户级持有。
	if err := auth.AuthorizeRolesPermissions(grantCtx(), domain.ScopeOrganization, []string{"r1"}, "allow"); err != nil {
		t.Fatalf("org-scoped role must allow org holder: %v", err)
	}
	assertForbidden(t, auth.AuthorizeRolesPermissions(grantCtx(), domain.ScopeTenant, []string{"r1"}, "allow"))
}

package service

import (
	"context"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/packages/go/domain"
)

// memberReadPort is the SQL-side seam of the Organization Membership read
// module. It answers a whole page at a time; no account, membership or role
// assembly belongs at the caller.
type memberReadPort interface {
	MembershipsForUsers(ctx context.Context, scope datascope.Scope, userIDs []string) (map[string][]domain.UserOrg, error)
	RolesForUsers(ctx context.Context, scope datascope.Scope, userIDs []string) (map[string][]string, error)
}

// memberScopes keeps the two independently derived scopes separate through
// the whole read. Reducing the role-query scope to a boolean here is what
// previously leaked member visibility into role assignment fields.
type memberScopes struct {
	members      datascope.Scope
	roles        datascope.Scope
	canReadRoles bool
}

// memberRead owns the authorized projection for member list, detail and
// export: scope derivation, grouped reads and field-by-field assembly.
type memberRead struct {
	repo     memberReadPort
	resolver ScopeResolver
}

func newMemberRead(repo memberReadPort, resolver ScopeResolver) *memberRead {
	return &memberRead{repo: repo, resolver: resolver}
}

// scopes derives member visibility and role-query permission from the same
// subject. Both coordinates come from the contract route declaration, never
// from an HTTP template or verb. Either scope being unavailable fails closed
// before any row read.
func (r *memberRead) scopes(ctx context.Context, routeID string) (memberScopes, error) {
	perm, err := routePermission(routeID)
	if err != nil {
		return memberScopes{}, scopeError(err)
	}
	members, err := r.resolver.ResolveContext(ctx, perm.Resource, perm.Action)
	if err != nil {
		return memberScopes{}, scopeError(err)
	}
	scopes := memberScopes{members: members}
	if subject, ok := domain.UserIDFromContext(ctx); ok {
		rolePerm, err := routePermission("listBindings")
		if err != nil {
			return memberScopes{}, scopeError(err)
		}
		roles, err := r.resolver.Resolve(ctx, subject, rolePerm.Resource, rolePerm.Action)
		if err != nil {
			return memberScopes{}, scopeError(err)
		}
		scopes.roles = roles
		scopes.canReadRoles = !roles.Empty()
	}
	return scopes, nil
}

// project builds one view per account with grouped reads. Every field keeps
// the scope it was authorized under: memberships and Primary Organization
// use member visibility; roles use only the role-query scope.
func (r *memberRead) project(ctx context.Context, scopes memberScopes, users []domain.User) ([]MemberView, error) {
	ids := make([]string, 0, len(users))
	for _, u := range users {
		ids = append(ids, u.ID)
	}
	memberships, err := r.repo.MembershipsForUsers(ctx, scopes.members, ids)
	if err != nil {
		return nil, mapMemberError(err)
	}
	var roles map[string][]string
	if scopes.canReadRoles {
		roles, err = r.repo.RolesForUsers(ctx, scopes.roles, ids)
		if err != nil {
			return nil, mapMemberError(err)
		}
	}
	out := make([]MemberView, 0, len(users))
	for _, u := range users {
		orgs := make([]MemberOrgView, 0)
		primary := ""
		for _, m := range memberships[u.ID] {
			if !scopes.members.Allows(m.OrgID) {
				continue
			}
			if m.IsPrimary {
				primary = m.OrgID
			}
			orgs = append(orgs, MemberOrgView{
				OrgID: m.OrgID, Status: m.Status, Title: m.Title,
				JoinedAt: m.CreatedAt, IsPrimary: m.IsPrimary,
			})
		}
		view := MemberView{
			ID: u.ID, Username: u.Username, DisplayName: u.DisplayName, EmailVerifiedAt: u.EmailVerifiedAt,
			AvatarURL: u.AvatarURL, Phone: u.Phone, Email: u.Email,
			AccountStatus: u.Status, PrimaryOrgID: primary, Memberships: orgs,
		}
		// 最近登录是账号级认证安全信息：只有租户级管理视图可见，
		// 组织级成员查询不返回（D1 契约）。
		if scopes.members.TenantWide {
			view.LastLoginAt = u.LastLoginAt
		}
		if scopes.canReadRoles {
			view.Roles = roles[u.ID]
		}
		out = append(out, view)
	}
	return out, nil
}

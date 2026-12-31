package service

import (
	"context"
	"errors"
	"strings"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/membership"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"gorm.io/gorm"
)

// assignmentScope requires tenant-level assignment authority. Organization
// management scope, even when it covers the target org, is not sufficient:
// adding or replacing relationships changes the shared account's visibility.
// routeID supplies the declared semantic permission coordinate.
func (s *MemberService) assignmentScope(ctx context.Context, routeID string) (datascope.Scope, error) {
	scope, err := datascope.NewGate(s.resolver).ResolveRoute(ctx, routeID)
	if err != nil {
		return datascope.Scope{}, err
	}
	if !scope.TenantWide {
		return datascope.Scope{}, forbidden("member assignment requires tenant-level authority")
	}
	return scope, nil
}

// SetOrgs 全量替换用户组织关联，只允许租户级分配权限执行。
func (s *MemberService) SetOrgs(ctx context.Context, id string, orgIDs []string) ([]domain.UserOrg, error) {
	scope, err := s.assignmentScope(ctx, ReplaceOrgsRoute)
	if err != nil {
		return nil, err
	}
	return s.assignOrgs(ctx, scope, id, orgIDs)
}

// AddMembership 只新增一个组织关系：保留其他组织、授权与共享凭据。
// 已存在有效关系时幂等返回；暂停关系不会被隐式恢复。
func (s *MemberService) AddMembership(ctx context.Context, userID, orgID string) ([]domain.UserOrg, error) {
	orgID = strings.TrimSpace(orgID)
	if orgID == "" {
		return nil, response.NewAPIError(response.CodeValidation, "org_id is required", nil)
	}
	scope, err := s.assignmentScope(ctx, AssignRoute)
	if err != nil {
		return nil, err
	}
	if _, err := s.repo.GetScoped(ctx, scope, userID); err != nil {
		return nil, mapNotFound(err, "user not found")
	}
	if err := s.repo.AddMembership(ctx, scope, userID, orgID); err != nil {
		switch {
		case errors.Is(err, membership.ErrScope), errors.Is(err, repository.ErrNotFound), errors.Is(err, gorm.ErrRecordNotFound):
			return nil, response.NewAPIError(response.CodeNotFound, "organization not found", nil)
		case errors.Is(err, membership.ErrInvalid):
			return nil, response.NewAPIError(response.CodeValidation, "membership cannot be implicitly resumed", nil)
		default:
			return nil, err
		}
	}
	return s.memberships(ctx, scope, userID)
}

// GetUserOrgs 返回用户的组织关联。账号的组织关系是跨组织可见性事实：
// 组织级管理员不能借它枚举其他组织的关系，因此与写入口使用同一道租户级闸门。
func (s *MemberService) GetUserOrgs(ctx context.Context, id string) ([]domain.UserOrg, error) {
	scope, err := s.assignmentScope(ctx, "getUserOrgs")
	if err != nil {
		return nil, err
	}
	if _, err := s.repo.GetScoped(ctx, scope, id); err != nil {
		return nil, mapNotFound(err, "user not found")
	}
	return s.memberships(ctx, scope, id)
}

func (s *MemberService) assignOrgs(ctx context.Context, scope datascope.Scope, userID string, orgIDs []string) ([]domain.UserOrg, error) {
	if _, err := s.repo.GetScoped(ctx, scope, userID); err != nil {
		return nil, mapNotFound(err, "user not found")
	}
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	bindings := make([]domain.UserOrg, 0, len(orgIDs))
	for i, orgID := range orgIDs {
		if strings.TrimSpace(orgID) == "" || seen[orgID] {
			return nil, response.NewAPIError(response.CodeValidation, "duplicate or empty org_id", nil)
		}
		seen[orgID] = true
		bindings = append(bindings, domain.UserOrg{
			TenantID: tenantID, UserID: userID, OrgID: orgID, IsPrimary: i == 0,
		})
	}
	if err := s.repo.ReplaceMemberships(ctx, scope, userID, bindings); err != nil {
		if errors.Is(err, membership.ErrInvalid) {
			return nil, response.NewAPIError(response.CodeValidation, "invalid membership assignment", nil)
		}
		return nil, mapMemberError(err)
	}
	return s.memberships(ctx, scope, userID)
}

// memberships returns current relationships without a second scope derivation.
func (s *MemberService) memberships(ctx context.Context, scope datascope.Scope, userID string) ([]domain.UserOrg, error) {
	rows, err := s.repo.MembershipsForUsers(ctx, scope, []string{userID})
	if err != nil {
		return nil, mapMemberError(err)
	}
	out := rows[userID]
	if out == nil {
		out = []domain.UserOrg{}
	}
	return out, nil
}

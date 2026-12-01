package service

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/membership"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// MemberView is an explicit projection for organization member queries.
// Adding a field to domain.User must never silently widen this view.
type MemberView struct {
	ID            string          `json:"id"`
	Username      string          `json:"username"`
	DisplayName   string          `json:"display_name"`
	AvatarURL     string          `json:"avatar_url,omitempty"`
	Phone         string          `json:"phone"`
	Email         string          `json:"email"`
	AccountStatus string          `json:"account_status"`
	PrimaryOrgID  string          `json:"primary_org_id,omitempty"`
	Memberships   []MemberOrgView `json:"memberships"`
	Roles         []string        `json:"roles,omitempty"`
}

type MemberOrgView struct {
	OrgID     string    `json:"org_id"`
	Status    string    `json:"status"`
	Title     string    `json:"title,omitempty"`
	JoinedAt  time.Time `json:"joined_at"`
	IsPrimary bool      `json:"is_primary"`
}

type MemberPage struct {
	Items  []MemberView `json:"items"`
	Total  int64        `json:"total"`
	Offset int          `json:"offset"`
	Limit  int          `json:"limit"`
}

// MemberService composes authoritative policy scope with repository reads.
// Both the route decision and every row read use the same scope derivation.
type MemberService struct {
	repo     repository.MemberRepository
	resolver *datascope.Resolver
}

func NewMemberService(repo repository.MemberRepository, resolver *datascope.Resolver) *MemberService {
	return &MemberService{repo: repo, resolver: resolver}
}

func (s *MemberService) List(ctx context.Context, resource, action, orgID string, offset, limit int) (*MemberPage, error) {
	scope, err := s.resolver.ResolveContext(ctx, resource, action)
	if err != nil {
		return nil, scopeError(err)
	}
	page, err := NormalizePagination(offset, limit, PageMax)
	if err != nil {
		return nil, err
	}
	users, err := s.repo.ListScoped(ctx, scope, strings.TrimSpace(orgID), page.Offset, page.Limit)
	if err != nil {
		return nil, mapMemberError(err)
	}
	total, err := s.repo.CountScoped(ctx, scope, strings.TrimSpace(orgID))
	if err != nil {
		return nil, mapMemberError(err)
	}
	views, err := s.views(ctx, scope, users)
	if err != nil {
		return nil, err
	}
	return &MemberPage{Items: views, Total: total, Offset: page.Offset, Limit: page.Limit}, nil
}

func (s *MemberService) Export(ctx context.Context, resource, action, orgID string) ([]MemberView, error) {
	scope, err := s.resolver.ResolveContext(ctx, resource, action)
	if err != nil {
		return nil, scopeError(err)
	}
	users, err := s.repo.ListScoped(ctx, scope, strings.TrimSpace(orgID), 0, PageMax)
	if err != nil {
		return nil, mapMemberError(err)
	}
	return s.views(ctx, scope, users)
}

func (s *MemberService) Get(ctx context.Context, resource, action, userID string) (*MemberView, error) {
	scope, err := s.resolver.ResolveContext(ctx, resource, action)
	if err != nil {
		return nil, scopeError(err)
	}
	u, err := s.repo.GetScoped(ctx, scope, userID)
	if err != nil {
		return nil, mapMemberError(err)
	}
	views, err := s.views(ctx, scope, []domain.User{*u})
	if err != nil {
		return nil, err
	}
	return &views[0], nil
}

// SetMembershipStatus rechecks the member's organization inside the same
// transaction as the transition. Suspending keeps the member queryable; ending
// terminates only this membership lifecycle and revokes its grants.
func (s *MemberService) SetMembershipStatus(ctx context.Context, resource, action, membershipID, status string) error {
	scope, err := s.resolver.ResolveContext(ctx, resource, action)
	if err != nil {
		return scopeError(err)
	}
	if status != domain.MembershipActive && status != domain.MembershipSuspended && status != domain.MembershipEnded {
		return response.NewAPIError(response.CodeValidation, "invalid membership status", nil)
	}
	err = s.repo.TransitionMembership(ctx, scope, membershipID, status)
	if errors.Is(err, membership.ErrScope) || errors.Is(err, repository.ErrNotFound) {
		return response.NewAPIError(response.CodeNotFound, "member not found", nil)
	}
	if errors.Is(err, membership.ErrInvalid) {
		return response.NewAPIError(response.CodeValidation, "invalid membership transition", nil)
	}
	return mapMemberError(err)
}

func (s *MemberService) views(ctx context.Context, scope datascope.Scope, users []domain.User) ([]MemberView, error) {
	canReadRoles := false
	if subject, ok := domain.UserIDFromContext(ctx); ok {
		roleScope, err := s.resolver.Resolve(ctx, subject, "/api/v1/role-bindings", "get")
		if err != nil {
			return nil, scopeError(err)
		}
		canReadRoles = !roleScope.Empty()
	}
	out := make([]MemberView, 0, len(users))
	for _, u := range users {
		memberships, err := s.repo.MembershipsInScope(ctx, scope, u.ID)
		if err != nil {
			return nil, mapMemberError(err)
		}
		orgs := make([]MemberOrgView, 0, len(memberships))
		primary := ""
		for _, m := range memberships {
			if !scope.Allows(m.OrgID) {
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
			ID: u.ID, Username: u.Username, DisplayName: u.DisplayName,
			AvatarURL: u.AvatarURL, Phone: u.Phone, Email: u.Email,
			AccountStatus: u.Status, PrimaryOrgID: primary, Memberships: orgs,
		}
		if canReadRoles {
			roles, err := s.repo.RolesInScope(ctx, scope, u.ID)
			if err != nil {
				return nil, mapMemberError(err)
			}
			view.Roles = roles
		}
		out = append(out, view)
	}
	return out, nil
}

func mapMemberError(err error) error {
	if err == nil {
		return nil
	}
	return err
}

func scopeError(err error) error {
	if errors.Is(err, datascope.ErrSubjectMissing) || errors.Is(err, datascope.ErrInvalidInput) {
		return response.NewAPIError(response.CodeForbidden, "authenticated subject is missing", nil)
	}
	return response.NewAPIError(response.CodeStateUnavailable, "authoritative policy state is unavailable", nil)
}

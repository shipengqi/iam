package service

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/membership"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"gorm.io/gorm"
)

// MemberView is an explicit projection for organization member queries.
// Adding a field to domain.User must never silently widen this view.
// Authentication security fields (locked_until, email_verified_at,
// last_login_at) are only emitted when the view was projected under a
// TenantWide scope (ADR-0001 / ADR-0015 / D1 §3).
type MemberView struct {
	LockedUntil     *time.Time      `json:"locked_until,omitempty"`
	EmailVerifiedAt *time.Time      `json:"email_verified_at,omitempty"`
	LastLoginAt     *time.Time      `json:"last_login_at,omitempty"`
	ID              string          `json:"id"`
	Username        string          `json:"username"`
	DisplayName     string          `json:"display_name"`
	AvatarURL       string          `json:"avatar_url,omitempty"`
	Phone           string          `json:"phone"`
	Email           string          `json:"email"`
	AccountStatus   string          `json:"account_status"`
	PrimaryOrgID    string          `json:"primary_org_id,omitempty"`
	Memberships     []MemberOrgView `json:"memberships"`
	Roles           []string        `json:"roles,omitempty"`
	tenantWide      bool
}

// IsTenantWide reports whether this projection was authorized for tenant-wide
// account security visibility.
func (v MemberView) IsTenantWide() bool { return v.tenantWide }

func (v MemberView) MarshalJSON() ([]byte, error) {
	if v.tenantWide {
		type tenantWideView struct {
			LockedUntil     *time.Time      `json:"locked_until"`
			EmailVerifiedAt *time.Time      `json:"email_verified_at"`
			LastLoginAt     *time.Time      `json:"last_login_at,omitempty"`
			ID              string          `json:"id"`
			Username        string          `json:"username"`
			DisplayName     string          `json:"display_name"`
			AvatarURL       string          `json:"avatar_url,omitempty"`
			Phone           string          `json:"phone"`
			Email           string          `json:"email"`
			AccountStatus   string          `json:"account_status"`
			PrimaryOrgID    string          `json:"primary_org_id,omitempty"`
			Memberships     []MemberOrgView `json:"memberships"`
			Roles           []string        `json:"roles,omitempty"`
		}
		return json.Marshal(tenantWideView{
			LockedUntil: v.LockedUntil, EmailVerifiedAt: v.EmailVerifiedAt, LastLoginAt: v.LastLoginAt,
			ID: v.ID, Username: v.Username, DisplayName: v.DisplayName, AvatarURL: v.AvatarURL,
			Phone: v.Phone, Email: v.Email, AccountStatus: v.AccountStatus,
			PrimaryOrgID: v.PrimaryOrgID, Memberships: v.Memberships, Roles: v.Roles,
		})
	}
	type orgScopedView struct {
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
	return json.Marshal(orgScopedView{
		ID: v.ID, Username: v.Username, DisplayName: v.DisplayName, AvatarURL: v.AvatarURL,
		Phone: v.Phone, Email: v.Email, AccountStatus: v.AccountStatus,
		PrimaryOrgID: v.PrimaryOrgID, Memberships: v.Memberships, Roles: v.Roles,
	})
}

type MemberOrgView struct {
	OrgID     string    `json:"org_id"`
	Status    string    `json:"status"`
	Title     string    `json:"title,omitempty"`
	JoinedAt  time.Time `json:"joined_at"`
	IsPrimary bool      `json:"is_primary"`
}

type MemberPage struct {
	Items      []MemberView `json:"items"`
	Total      int64        `json:"total"`
	Offset     int          `json:"offset"`
	Limit      int          `json:"limit"`
	TenantWide bool         `json:"-"`
}

// MemberService composes authoritative policy scope with repository reads.
// Both the route decision and every row read use the same scope derivation.
type MemberService struct {
	repo     repository.MemberRepository
	resolver ScopeResolver
	// read 是成员读取的唯一投影实现；入口只负责分页、路由和写入事务。
	read *memberRead
}

func NewMemberService(repo repository.MemberRepository, resolver ScopeResolver) *MemberService {
	if repo == nil || resolver == nil {
		panic("service: incomplete MemberService dependencies")
	}
	return &MemberService{repo: repo, resolver: resolver, read: newMemberRead(repo, resolver)}
}

func (s *MemberService) List(ctx context.Context, routeID, orgID, q, status string, offset, limit int) (*MemberPage, error) {
	scopes, err := s.read.scopes(ctx, routeID)
	if err != nil {
		return nil, err
	}
	page, err := NormalizePagination(offset, limit, PageMax)
	if err != nil {
		return nil, err
	}
	users, err := s.repo.ListScoped(ctx, scopes.members, strings.TrimSpace(orgID), q, status, page.Offset, page.Limit)
	if err != nil {
		return nil, mapMemberError(err)
	}
	total, err := s.repo.CountScoped(ctx, scopes.members, strings.TrimSpace(orgID), q, status)
	if err != nil {
		return nil, mapMemberError(err)
	}
	views, err := s.read.project(ctx, scopes, users)
	if err != nil {
		return nil, err
	}
	return &MemberPage{
		Items: views, Total: total, Offset: page.Offset, Limit: page.Limit,
		TenantWide: scopes.members.TenantWide,
	}, nil
}

func (s *MemberService) Export(ctx context.Context, routeID, orgID string) ([]MemberView, error) {
	scopes, err := s.read.scopes(ctx, routeID)
	if err != nil {
		return nil, err
	}
	users, err := s.repo.ListScoped(ctx, scopes.members, strings.TrimSpace(orgID), "", "", 0, PageMax)
	if err != nil {
		return nil, mapMemberError(err)
	}
	return s.read.project(ctx, scopes, users)
}

func (s *MemberService) Get(ctx context.Context, routeID, userID string) (*MemberView, error) {
	scopes, err := s.read.scopes(ctx, routeID)
	if err != nil {
		return nil, err
	}
	u, err := s.repo.GetScoped(ctx, scopes.members, userID)
	if err != nil {
		return nil, mapMemberError(err)
	}
	views, err := s.read.project(ctx, scopes, []domain.User{*u})
	if err != nil {
		return nil, err
	}
	return &views[0], nil
}

// SetMembershipStatus rechecks the member's organization inside the same
// transaction as the transition. Suspending keeps the member queryable; ending
// terminates only this membership lifecycle and revokes its grants.
func (s *MemberService) SetMembershipStatus(ctx context.Context, routeID, membershipID, status string) error {
	scope, err := datascope.NewGate(s.resolver).ResolveRoute(ctx, routeID)
	if err != nil {
		return err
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

func mapMemberError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, repository.ErrNotFound) || errors.Is(err, gorm.ErrRecordNotFound) {
		return response.NewAPIError(response.CodeNotFound, "member not found", nil)
	}
	return err
}

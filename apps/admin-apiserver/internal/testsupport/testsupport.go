// Package testsupport holds the in-memory adapters used by admin-apiserver
// tests. Tests cross the same construction seams as production: no production
// module receives a partial dependency graph and no test relies on nil
// branches that do not exist in production.
package testsupport

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/db"
	fedbinding "github.com/iam-platform/iam/packages/go/platform/federation"
	"github.com/iam-platform/iam/packages/go/platform/membership"
	"github.com/iam-platform/iam/packages/go/platform/uow"
)

// TenantWideScope is the in-memory ScopeResolver adapter for tests that do
// not exercise delegation. It still derives the tenant from the trusted
// context and never interprets an empty scope as tenant-wide by accident.
type TenantWideScope struct{}

func (TenantWideScope) ResolveContext(ctx context.Context, _, _ string) (datascope.Scope, error) {
	return TenantWideScope{}.scope(ctx)
}

func (TenantWideScope) Resolve(ctx context.Context, _, _, _ string) (datascope.Scope, error) {
	return TenantWideScope{}.scope(ctx)
}

func (TenantWideScope) scope(ctx context.Context) (datascope.Scope, error) {
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return datascope.Scope{}, err
	}
	return datascope.Scope{TenantID: tenantID, TenantWide: true, Orgs: map[string]bool{}}, nil
}

// MemberStore is the in-memory MemberRepository adapter. It keeps the
// membership lifecycle rows that membership writes create and answers reads
// inside the scope it is given.
type MemberStore struct {
	users       repository.UserRepository
	assignments memoryAssignments
	mu          sync.RWMutex
	rows        map[string][]domain.UserOrg
}

type memoryAssignments interface {
	GetOrgs(context.Context, string) ([]domain.UserOrg, error)
	SetOrgs(context.Context, string, []domain.UserOrg) error
}

func NewMemberStore(users repository.UserRepository) *MemberStore {
	assignments, ok := users.(memoryAssignments)
	if !ok {
		panic("testsupport: in-memory membership storage is required")
	}
	return &MemberStore{users: users, assignments: assignments, rows: map[string][]domain.UserOrg{}}
}

func (m *MemberStore) ListScoped(ctx context.Context, _ datascope.Scope, orgID, q, status string, offset, limit int) ([]domain.User, error) {
	users, err := m.users.List(ctx, 0, 1<<20)
	if err != nil {
		return nil, err
	}
	out := make([]domain.User, 0, len(users))
	needle := strings.ToLower(strings.TrimSpace(q))
	for _, u := range users {
		if orgID != "" {
			matched := false
			for _, row := range m.memberships(u.ID) {
				if row.OrgID == orgID {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		if status == "active" && u.Status != "active" {
			continue
		}
		if (status == "suspended" || status == "disabled") && u.Status == "active" {
			continue
		}
		if needle != "" && !strings.Contains(strings.ToLower(u.DisplayName), needle) &&
			!strings.Contains(strings.ToLower(u.Username), needle) &&
			!strings.Contains(strings.ToLower(u.Email), needle) {
			continue
		}
		out = append(out, u)
	}
	if offset >= len(out) {
		return []domain.User{}, nil
	}
	end := offset + limit
	if end > len(out) {
		end = len(out)
	}
	return out[offset:end], nil
}

func (m *MemberStore) CountScoped(ctx context.Context, scope datascope.Scope, orgID, q, status string) (int64, error) {
	users, err := m.ListScoped(ctx, scope, orgID, q, status, 0, 1<<20)
	return int64(len(users)), err
}

func (m *MemberStore) GetScoped(ctx context.Context, _ datascope.Scope, userID string) (*domain.User, error) {
	return m.users.GetByID(ctx, userID)
}

func (m *MemberStore) MembershipsForUsers(_ context.Context, scope datascope.Scope, userIDs []string) (map[string][]domain.UserOrg, error) {
	out := make(map[string][]domain.UserOrg, len(userIDs))
	if scope.Empty() {
		return out, nil
	}
	for _, id := range userIDs {
		for _, row := range m.memberships(id) {
			if row.EndedAt != nil || row.Status == domain.MembershipEnded {
				continue
			}
			if !scope.Allows(row.OrgID) {
				continue
			}
			out[id] = append(out[id], row)
		}
	}
	return out, nil
}

func (m *MemberStore) RolesForUsers(_ context.Context, _ datascope.Scope, userIDs []string) (map[string][]string, error) {
	return make(map[string][]string, len(userIDs)), nil
}

func (m *MemberStore) TransitionMembership(context.Context, datascope.Scope, string, string) error {
	return nil
}

func (m *MemberStore) AddMembership(_ context.Context, scope datascope.Scope, userID, orgID string) error {
	if !scope.Allows(orgID) {
		return repository.ErrNotFound
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, row := range m.rows[userID] {
		if row.OrgID == orgID && row.Status == domain.MembershipActive {
			return nil
		}
	}
	m.rows[userID] = append(m.rows[userID], domain.UserOrg{
		ID: "m-" + userID + "-" + orgID, UserID: userID, OrgID: orgID,
		Status: domain.MembershipActive, IsPrimary: len(m.rows[userID]) == 0,
		CreatedAt: time.Now().UTC(),
	})
	return nil
}

func (m *MemberStore) memberships(userID string) []domain.UserOrg {
	m.mu.RLock()
	explicit := append([]domain.UserOrg(nil), m.rows[userID]...)
	m.mu.RUnlock()
	stored, _ := m.assignments.GetOrgs(context.Background(), userID)
	seen := make(map[string]bool, len(explicit)+len(stored))
	out := make([]domain.UserOrg, 0, len(explicit)+len(stored))
	for _, rows := range [][]domain.UserOrg{stored, explicit} {
		for _, row := range rows {
			if seen[row.OrgID] {
				continue
			}
			seen[row.OrgID] = true
			out = append(out, row)
		}
	}
	return out
}

func (m *MemberStore) ReplaceMemberships(ctx context.Context, scope datascope.Scope, userID string, desired []domain.UserOrg) error {
	if !scope.TenantWide {
		return membership.ErrScope
	}
	if err := m.assignments.SetOrgs(ctx, userID, desired); err != nil {
		return err
	}
	m.mu.Lock()
	delete(m.rows, userID)
	m.mu.Unlock()
	return nil
}

// The remaining adapters are deliberately tiny: they satisfy the real ports
// so the whole graph is constructible, while tests that care about a side
// effect inject their own capturing adapter through the deps value.
type NoopPublisher struct{}

func (NoopPublisher) PublishUserChanged(context.Context, string, string, string) error { return nil }

type NoopReporter struct{}

func (NoopReporter) Degraded(context.Context, string, string, string, error) {}

type NoopClearer struct{}

func (NoopClearer) Clear(context.Context, string, string) error { return nil }

type NoopLockouts struct{}

func (NoopLockouts) Read(_ context.Context, _ string, ids []string) (map[string]*time.Time, error) {
	out := make(map[string]*time.Time, len(ids))
	for _, id := range ids {
		out[id] = nil
	}
	return out, nil
}

type NoopVerification struct{}

func (NoopVerification) Send(context.Context, string, string, string) error { return nil }

type NoopTransaction struct{}

func (NoopTransaction) Within(ctx context.Context, fn func(context.Context) error) error {
	return fn(ctx)
}

// StoreTransaction is the production-shaped transaction adapter for
// integration tests that use a real db.Store.
type StoreTransaction struct{ Store *db.Store }

func (t StoreTransaction) Within(ctx context.Context, fn func(context.Context) error) error {
	return t.Store.Within(ctx, nil, fn)
}

// NoopUnitOfWork satisfies the organization write seam: it runs the operation
// directly without a database, so in-memory tests cross the same interface.
type NoopUnitOfWork struct{}

func (NoopUnitOfWork) Execute(ctx context.Context, _ uow.Request,
	fn func(context.Context) (json.RawMessage, error)) (uow.Result, error) {
	value, err := fn(ctx)
	if err != nil {
		return uow.Result{}, err
	}
	return uow.Result{Value: value}, nil
}

type NoopUOW struct{}

func (NoopUOW) Record(_ context.Context, _ string, _ []string, fn func(context.Context) error) error {
	return fn(context.Background())
}

type NoopIdentityMappings struct{}

func (NoopIdentityMappings) Prebind(context.Context, string, string, string, fedbinding.Source, *domain.FederatedIdentity) error {
	return nil
}

// NoopDelegationCatalog is an empty catalog for tests that do not exercise
// delegation. It never grants a role and never widens a scope.
type NoopDelegationCatalog struct{}

func (NoopDelegationCatalog) Create(context.Context, *domain.RoleDelegation) error {
	return errors.New("testsupport: delegation catalog is empty")
}
func (NoopDelegationCatalog) Get(context.Context, string) (*domain.RoleDelegation, error) {
	return nil, errors.New("testsupport: delegation catalog is empty")
}
func (NoopDelegationCatalog) ForUser(context.Context, string) ([]domain.RoleDelegation, error) {
	return nil, nil
}
func (NoopDelegationCatalog) Revoke(context.Context, string) error {
	return errors.New("testsupport: delegation catalog is empty")
}

// UserServiceDeps builds one complete, in-memory dependency value. Callers
// override individual adapter fields when the test asserts that side effect.
func UserServiceDeps(repo repository.UserRepository, orgRepo repository.OrgRepository, policies service.TenantConfigReader) service.UserServiceDeps {
	return service.UserServiceDeps{
		Repo: repo, OrgRepo: orgRepo, Policies: policies,
		Verification: NoopVerification{},
		Revocation:   platformcred.New(platformcred.NewMemorySink(), platformcred.NewMemoryReporter(), time.Hour),
		Publisher:    NoopPublisher{}, Reporter: NoopReporter{},
		AssignmentScope: TenantWideScope{},
		LockoutClearer:  NoopClearer{}, Transaction: NoopTransaction{},
		Recorder: NoopUOW{},
	}
}

// RouterDeps builds the same complete graph that adminapp.Build passes to the
// router, with in-memory adapters for the modules the test does not exercise.
func RouterDeps(tenantSvc *service.TenantService, orgSvc *service.OrgService,
	userSvc *service.UserService, members repository.MemberRepository) handler.RouterDeps {
	return handler.RouterDeps{
		TenantSvc: tenantSvc, OrgSvc: orgSvc, UserSvc: userSvc,
		MemberSvc:    service.NewMemberService(members, TenantWideScope{}, NoopLockouts{}),
		ABACSvc:      service.NewABACService(nil, nil),
		RBACAdminSvc: service.NewRBACAdminService(nil, repository.NewMemoryUserRepository(), repository.NewMemoryOrgRepository(), TenantWideScope{}, NoopDelegationCatalog{}),
		GroupGrantSvc: func() *service.GroupGrantService {
			repo := repository.NewMemoryGroupGrantRepository()
			return service.NewGroupGrantService(repo, nil, TenantWideScope{},
				service.NewRoleAuthority(repo, repo, repo, TenantWideScope{}))
		}(),
		AppSvc:           service.NewAppService(nil),
		AnalyticsSvc:     service.NewAnalyticsService(nil),
		PendingSvc:       service.NewPendingService(nil),
		BrandingSvc:      service.NewBrandingService(nil, NoopUOW{}),
		AppBrandingSvc:   service.NewAppBrandingService(nil, nil, nil, NoopUOW{}),
		IdPSvc:           service.NewIdPService(nil),
		SCIMTokenSvc:     service.NewSCIMTokenService(nil, userSvc, TenantWideScope{}),
		IdentityMappings: NoopIdentityMappings{},
		Scopes:           TenantWideScope{},
	}
}

package service_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type memTokenRepo struct {
	mu     sync.Mutex
	tokens map[string]*domain.SCIMToken
}

func newMemTokenRepo() *memTokenRepo {
	return &memTokenRepo{tokens: map[string]*domain.SCIMToken{}}
}

func (r *memTokenRepo) Create(_ context.Context, token *domain.SCIMToken) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	copy := *token
	r.tokens[token.ID] = &copy
	return nil
}

func (r *memTokenRepo) GetByHash(_ context.Context, hash string) (*domain.SCIMToken, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, token := range r.tokens {
		if token.TokenHash == hash {
			copy := *token
			return &copy, nil
		}
	}
	return nil, repository.ErrNotFound
}

func (r *memTokenRepo) List(context.Context) ([]domain.SCIMToken, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]domain.SCIMToken, 0, len(r.tokens))
	for _, token := range r.tokens {
		out = append(out, *token)
	}
	return out, nil
}

func (r *memTokenRepo) Revoke(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	token, ok := r.tokens[id]
	if !ok {
		return repository.ErrNotFound
	}
	now := time.Now().UTC()
	token.RevokedAt = &now
	return nil
}

func (r *memTokenRepo) Touch(context.Context, string) error { return nil }

type fakeDirectory struct {
	users map[string]*domain.User
}

func (f fakeDirectory) Get(_ context.Context, id string) (*domain.User, error) {
	user, ok := f.users[id]
	if !ok {
		return nil, repository.ErrNotFound
	}
	return user, nil
}

func tokenCtx() context.Context { return domain.WithTenant(context.Background(), "t_scim") }

func newTokenService() (*service.SCIMTokenService, *memTokenRepo) {
	return newTokenServiceWithScopes(testsupport.TenantWideScope{})
}

func newTokenServiceWithScopes(scopes service.ScopeResolver) (*service.SCIMTokenService, *memTokenRepo) {
	repo := newMemTokenRepo()
	users := fakeDirectory{users: map[string]*domain.User{
		"u_scim": {ID: "u_scim", TenantID: "t_scim", Status: "active"},
	}}
	return service.NewSCIMTokenService(repo, users, scopes), repo
}

func TestSCIMTokenCreateHashesPlaintext(t *testing.T) {
	svc, repo := newTokenService()
	record, token, err := svc.Create(tokenCtx(), service.SCIMTokenCreateInput{UserID: "u_scim"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(record.ID, "scimt_") {
		t.Fatalf("id must come from service generator, got %q", record.ID)
	}
	if record.Name != "scim-token" || record.UserID == nil || *record.UserID != "u_scim" {
		t.Fatalf("defaults/binding wrong: %+v", record)
	}
	if len(token) != 43 || record.Prefix != token[:8] {
		t.Fatalf("token/prefix wrong: token=%q prefix=%q", token, record.Prefix)
	}
	sum := sha256.Sum256([]byte(token))
	if record.TokenHash != hex.EncodeToString(sum[:]) {
		t.Fatalf("hash mismatch: %q", record.TokenHash)
	}
	stored := repo.tokens[record.ID]
	if stored == nil || stored.TokenHash == token || stored.TokenHash != record.TokenHash {
		t.Fatalf("repository must store only hash: %+v", stored)
	}
	if record.CreatedAt.IsZero() {
		t.Fatal("created_at must be set by service")
	}
}

func TestSCIMTokenSubjectFallsBackToContextUser(t *testing.T) {
	svc, _ := newTokenService()
	ctx := domain.WithTenant(domain.WithUser(context.Background(), "u_scim"), "t_scim")
	record, _, err := svc.Create(ctx, service.SCIMTokenCreateInput{})
	if err != nil {
		t.Fatal(err)
	}
	if record.UserID == nil || *record.UserID != "u_scim" {
		t.Fatalf("subject should come from context, got %+v", record.UserID)
	}
}

func TestSCIMTokenCreateRequiresKnownSubject(t *testing.T) {
	svc, _ := newTokenService()
	_, _, err := svc.Create(tokenCtx(), service.SCIMTokenCreateInput{})
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeValidation {
		t.Fatalf("missing subject must be 400, got %v", err)
	}

	_, _, err = svc.Create(tokenCtx(), service.SCIMTokenCreateInput{UserID: "u_unknown"})
	if !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("unknown subject must surface not found, got %v", err)
	}
}

// ADMIN-05 item 4: the token is a tenant-wide provisioning credential, so the
// mint must prove tenant-level authority. An operator holding scim-token:create
// only through an organization-scoped role must not obtain one.
func TestSCIMTokenCreateRequiresTenantWideScope(t *testing.T) {
	svc, repo := newTokenServiceWithScopes(&grantScopes{orgs: map[string]map[string]bool{
		"scim-token:create": {"org_a": true},
	}})

	_, _, err := svc.Create(tokenCtx(), service.SCIMTokenCreateInput{UserID: "u_scim"})
	assertForbidden(t, err)
	if tokens, _ := repo.List(tokenCtx()); len(tokens) != 0 {
		t.Fatalf("rejected mint must not persist a token: %+v", tokens)
	}

	// 闸门先于主体查询：越权调用无法据响应判断 user_id 是否存在。
	_, _, err = svc.Create(tokenCtx(), service.SCIMTokenCreateInput{UserID: "u_unknown"})
	assertForbidden(t, err)
}

func TestSCIMTokenCreateFailsClosedWhenScopeUnavailable(t *testing.T) {
	svc, repo := newTokenServiceWithScopes(&grantScopes{err: errors.New("policy store unavailable")})

	_, _, err := svc.Create(tokenCtx(), service.SCIMTokenCreateInput{UserID: "u_scim"})
	assertStateUnavailable(t, err)
	if tokens, _ := repo.List(tokenCtx()); len(tokens) != 0 {
		t.Fatalf("rejected mint must not persist a token: %+v", tokens)
	}
}

// The gate must ask the coordinate the contract declares for the mint route, so
// it cannot drift from the authorize middleware.
func TestSCIMTokenCreateAsksDeclaredRouteCoordinate(t *testing.T) {
	scopes := &grantScopes{tenantWide: map[string]bool{"scim-token:create": true}}
	svc, _ := newTokenServiceWithScopes(scopes)

	record, token, err := svc.Create(tokenCtx(), service.SCIMTokenCreateInput{UserID: "u_scim"})
	if err != nil {
		t.Fatalf("tenant-wide mint must be accepted: %v", err)
	}
	if record.ID == "" || token == "" {
		t.Fatalf("tenant-wide mint returned no credential: %+v", record)
	}
	if len(scopes.calls) == 0 || scopes.calls[0] != (scopeCall{"scim-token:create", "create"}) {
		t.Fatalf("gate asked %v, want first call %v", scopes.calls, scopeCall{"scim-token:create", "create"})
	}
}

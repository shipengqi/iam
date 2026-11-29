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
	repo := newMemTokenRepo()
	users := fakeDirectory{users: map[string]*domain.User{
		"u_scim": {ID: "u_scim", TenantID: "t_scim", Status: "active"},
	}}
	return service.NewSCIMTokenService(repo, users), repo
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

// Package consent owns the OAuth grant model: what an end-user has authorized
// for a client, incremental consent for new scopes, and revocation. The gate
// and the self-service endpoints cross this one interface; no caller assembles
// grant semantics itself.
package consent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Grant is one active or revoked authorization of a user to a client.
type Grant struct {
	ID        string
	TenantID  string
	UserID    string
	ClientID  string
	Scopes    string
	GrantedAt time.Time
	RevokedAt *time.Time
	Version   int64
}

// Store is the persistence seam. Only the deep module writes grant state.
type Store interface {
	Active(ctx context.Context, tenantID, userID, clientID string) (*Grant, error)
	ListActive(ctx context.Context, tenantID, userID string) ([]Grant, error)
	// GrantActive records consent atomically: it merges the requested scopes into
	// the single active grant of (tenant, user, client), creating it when absent,
	// and bumps the version. The read-merge-write is one serialized step, so
	// concurrent submissions neither collide on the active-grant index nor lose
	// each other's incremental scopes. Revoked records are never rewritten.
	GrantActive(ctx context.Context, tenantID, userID, clientID, scopes string) error
	// Revoke marks the active grant revoked. Idempotent.
	Revoke(ctx context.Context, tenantID, userID, clientID string) error
}

// ErrNoGrant means no active authorization exists.
var ErrNoGrant = errors.New("consent: no active grant")

// Service owns the grant decisions.
type Service struct {
	store Store
}

func New(store Store) *Service {
	if store == nil {
		panic("consent: store required")
	}
	return &Service{store: store}
}

// Active returns the current authorization, or ErrNoGrant.
func (s *Service) Active(ctx context.Context, tenantID, userID, clientID string) (*Grant, error) {
	if tenantID == "" || userID == "" || clientID == "" {
		return nil, ErrNoGrant
	}
	return s.store.Active(ctx, tenantID, userID, clientID)
}

// List returns all active grants for a user (the "authorized applications" view).
func (s *Service) List(ctx context.Context, tenantID, userID string) ([]Grant, error) {
	return s.store.ListActive(ctx, tenantID, userID)
}

// Satisfied reports whether requested scopes are a subset of the active grant.
// No grant means nothing is satisfied.
func Satisfied(grant *Grant, requestedScopes string) bool {
	if grant == nil {
		return false
	}
	have := map[string]bool{}
	for _, s := range strings.Fields(grant.Scopes) {
		have[s] = true
	}
	for _, s := range strings.Fields(requestedScopes) {
		if !have[s] {
			return false
		}
	}
	return true
}

// Grant records consent. Re-granting with a larger scope set updates the active
// record (incremental consent); the previous state stays in the audit trail
// through version increments. The store owns the atomic read-merge-write, so
// this call is safe against concurrent submissions for the same subject.
func (s *Service) Grant(ctx context.Context, tenantID, userID, clientID, scopes string) error {
	if tenantID == "" || userID == "" || clientID == "" || strings.TrimSpace(scopes) == "" {
		return fmt.Errorf("consent: grant requires tenant, user, client and scopes")
	}
	return s.store.GrantActive(ctx, tenantID, userID, clientID, scopes)
}

// Revoke withdraws consent. Idempotent; the gate sees the result on next check.
func (s *Service) Revoke(ctx context.Context, tenantID, userID, clientID string) error {
	if tenantID == "" || userID == "" || clientID == "" {
		return fmt.Errorf("consent: revoke requires tenant, user and client")
	}
	return s.store.Revoke(ctx, tenantID, userID, clientID)
}

// grantedScopes folds a consent request into the current grant state. A first
// grant starts at version 1; re-granting unions scopes so incremental consent
// never drops an earlier authorization, and bumps the version.
func grantedScopes(current *Grant, requested string) (scopes string, version int64) {
	if current == nil {
		return unionScopes("", requested), 1
	}
	return unionScopes(current.Scopes, requested), current.Version + 1
}

func unionScopes(a, b string) string {
	seen := map[string]bool{}
	var out []string
	for _, s := range strings.Fields(a + " " + b) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return strings.Join(out, " ")
}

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
	// Save upserts one active grant; revoked records are never rewritten.
	Save(ctx context.Context, grant Grant) error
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
// through version increments in the store.
func (s *Service) Grant(ctx context.Context, tenantID, userID, clientID, scopes string) error {
	if tenantID == "" || userID == "" || clientID == "" || strings.TrimSpace(scopes) == "" {
		return fmt.Errorf("consent: grant requires tenant, user, client and scopes")
	}
	current, err := s.store.Active(ctx, tenantID, userID, clientID)
	if err != nil && !errors.Is(err, ErrNoGrant) {
		return err
	}
	version := int64(1)
	id := fmt.Sprintf("g_%d", time.Now().UnixNano())
	if current != nil {
		// 复用 active 记录主键：唯一索引 (tenant,user,client) 保证每主体只有一条 active。
		id, version = current.ID, current.Version+1
		scopes = unionScopes(current.Scopes, scopes)
	}
	return s.store.Save(ctx, Grant{
		ID: id, TenantID: tenantID,
		UserID: userID, ClientID: clientID, Scopes: scopes,
		GrantedAt: time.Now().UTC(), Version: version,
	})
}

// Revoke withdraws consent. Idempotent; the gate sees the result on next check.
func (s *Service) Revoke(ctx context.Context, tenantID, userID, clientID string) error {
	if tenantID == "" || userID == "" || clientID == "" {
		return fmt.Errorf("consent: revoke requires tenant, user and client")
	}
	return s.store.Revoke(ctx, tenantID, userID, clientID)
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

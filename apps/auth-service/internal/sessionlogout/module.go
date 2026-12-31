// Package sessionlogout coordinates local revocation and notifications shared by all login protocols.
package sessionlogout

import (
	"context"
	"log/slog"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
)

type Notifier interface {
	NotifySessionLogout(context.Context, string, string, string, []*oidc.Client) error
}
type Notifications interface {
	NotifyRevokedSession(context.Context, string, string, string)
}
type Deps struct {
	Sessions       sso.Store
	Revocation     platformcred.SubjectRevocation
	Clients        oidc.ClientReader
	SessionClients sso.ClientIndex
	Notifier       Notifier
}
type Module struct {
	sessions   sso.Store
	revocation platformcred.SubjectRevocation
	clients    oidc.ClientReader
	index      sso.ClientIndex
	notifier   Notifier
}

func New(d Deps) *Module {
	if d.Sessions == nil || d.Revocation == nil || d.Clients == nil || d.SessionClients == nil {
		panic("sessionlogout: incomplete dependencies")
	}
	return &Module{sessions: d.Sessions, revocation: d.Revocation, clients: d.Clients, index: d.SessionClients, notifier: d.Notifier}
}
func (r *Module) Revoke(ctx context.Context, scope platformcred.Scope) error {
	return r.revocation.Revoke(ctx, scope)
}
func (r *Module) NotifyScope(ctx context.Context, scope platformcred.Scope, fallback *oidc.Client) {
	r.Notify(ctx, scope.TenantID, scope.UserID, scope.SessionID, fallback)
}
func (r *Module) NotifyRevokedSession(ctx context.Context, tenant, user, handle string) {
	r.Notify(ctx, tenant, user, handle, nil)
}
func (r *Module) Notify(ctx context.Context, tenantID, userID, sessionID string, fallback *oidc.Client) {
	if r.notifier == nil || sessionID == "" || tenantID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	ids := []string{}
	bound, err := r.index.ClientsForSession(ctx, tenantID, sessionID)
	if err != nil {
		slog.Warn("back-channel: session client lookup failed", "error", err, "tenant", tenantID)
	}
	ids = append(ids, bound...)
	if fallback != nil {
		ids = append(ids, fallback.ClientID)
	}
	seen := map[string]bool{}
	clients := []*oidc.Client{}
	for _, id := range ids {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		client, err := r.clients.GetByClientID(ctx, tenantID, id)
		if (oidc.ClientEligibility{
			Client: client, LookupErr: err, TargetTenant: tenantID, NeedLogoutURI: true,
		}).Decide() != oidc.ClientEligible {
			continue
		}
		clients = append(clients, client)
	}
	if len(clients) == 0 {
		return
	}
	if err := r.notifier.NotifySessionLogout(ctx, tenantID, userID, sessionID, clients); err != nil {
		slog.Warn("back-channel: logout notification enqueue failed", "error", err, "tenant", tenantID)
	}
}

// Session resolves a logout cookie in its identity domain before local revocation removes it.
func (r *Module) Session(ctx context.Context, tenant, token string) (*sso.Session, error) {
	return r.sessions.Get(ctx, tenant, token)
}

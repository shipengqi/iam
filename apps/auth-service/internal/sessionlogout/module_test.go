package sessionlogout_test

import (
	"context"
	"errors"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionlogout"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
)

type clients map[string]*oidc.Client

func (c clients) GetByClientID(_ context.Context, tenant, id string) (*oidc.Client, error) {
	client := c[id]
	if client == nil || client.TenantID != tenant {
		return nil, oidc.ErrClientNotFound
	}
	return client, nil
}

type revoked struct {
	err    error
	scopes []platformcred.Scope
}

func (r *revoked) Revoke(_ context.Context, scope platformcred.Scope) error {
	r.scopes = append(r.scopes, scope)
	return r.err
}

type notifier struct {
	calls                int
	tenant, user, handle string
	clients              []*oidc.Client
	err                  error
}

func (n *notifier) NotifySessionLogout(_ context.Context, tenant, user, handle string, clients []*oidc.Client) error {
	n.calls++
	n.tenant, n.user, n.handle, n.clients = tenant, user, handle, clients
	return n.err
}

func TestSharedLogoutNotificationUsesCurrentSessionClients(t *testing.T) {
	ctx := context.Background()
	index := sso.NewMemoryClientIndex()
	for _, id := range []string{"active", "disabled", "foreign", "missing"} {
		if err := index.BindClient(ctx, "t", "handle", id); err != nil {
			t.Fatal(err)
		}
	}
	active := &oidc.Client{TenantID: "t", ClientID: "active", Status: "active", BackChannelLogoutURI: "https://rp.example/logout"}
	fallback := &oidc.Client{TenantID: "t", ClientID: "fallback", Status: "active", BackChannelLogoutURI: "https://fallback.example/logout"}
	reader := clients{"active": active, "disabled": {TenantID: "t", ClientID: "disabled", Status: "disabled", BackChannelLogoutURI: "https://disabled.example/logout"}, "foreign": {TenantID: "other", ClientID: "foreign", Status: "active", BackChannelLogoutURI: "https://foreign.example/logout"}, "fallback": fallback}
	sent := &notifier{}
	rev := &revoked{}
	module := sessionlogout.New(sessionlogout.Deps{Sessions: sso.NewMemoryStore(), Revocation: rev, Clients: reader, SessionClients: index, Notifier: sent})
	module.Notify(ctx, "t", "u", "handle", fallback)
	if sent.calls != 1 || sent.tenant != "t" || sent.user != "u" || sent.handle != "handle" || len(sent.clients) != 2 {
		t.Fatalf("notification: %+v", sent)
	}
	found := map[string]bool{}
	for _, client := range sent.clients {
		found[client.ClientID] = true
	}
	if !found["active"] || !found["fallback"] {
		t.Fatalf("notification selected wrong clients: %v", found)
	}
	// Federation and device revocation share the same current-client filtering.
	sent.calls = 0
	module.NotifyRevokedSession(ctx, "t", "u", "handle")
	if sent.calls != 1 || len(sent.clients) != 1 || sent.clients[0].ClientID != "active" {
		t.Fatalf("shared notification: %+v", sent)
	}
	sent.err = errors.New("queue unavailable")
	module.NotifyRevokedSession(ctx, "t", "u", "handle")
	if len(rev.scopes) != 0 {
		t.Fatal("notification retried local revocation")
	}
}

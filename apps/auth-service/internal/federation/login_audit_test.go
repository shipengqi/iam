package federation

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion/completiontest"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type fedAuditPub struct {
	events []mq.Event
	err    error
}

func (p *fedAuditPub) Publish(_ context.Context, topic string, ev mq.Event) error {
	if p.err != nil {
		return p.err
	}
	if topic != "audit" {
		return errors.New("unexpected topic")
	}
	p.events = append(p.events, ev)
	return nil
}

// TestFederationCallbackAuditsBeforeIssuingSession verifies that federated
// Callback emits a durable login Audit Event through the unified
// authcompletion seam and fails closed (503, no session issued) if audit fails.
func TestFederationCallbackAuditsBeforeIssuingSession(t *testing.T) {
	fixture := newC1OIDCFixture(t, "client-1", "secret", "ext-1", "token-1", map[string]any{"sub": "ext-1", "email": "alice@example.com"})
	cfg, _ := json.Marshal(domain.IdPConfig{
		OIDC: &domain.OIDCIdPConfig{Issuer: fixture.server.URL, ClientID: "client-1", ClientSecret: "secret"},
	})
	user := &domain.User{ID: "u_fed", TenantID: "t_test", Status: domain.AccountActive, CredentialVersion: 1}
	pub := &fedAuditPub{}
	adm := tenantadmission.NewStubAdmission()
	sessions := sso.NewMemoryStore()
	comp := completiontest.ForUser(user, adm).WithAuditor(notify.NewAuditor(pub))
	svc := NewService(
		&fakeProviderStore{providers: map[string]*domain.IdentityProvider{
			"google": {Key: "google", Type: "oidc", Name: "Google", Config: string(cfg), Status: "active"},
		}},
		NewMemoryStateStore(),
		&fakeResolver{user: user},
		sessionissue.NewStub(sessions),
		"http://localhost:18080",
		nil,
		comp,
	)

	// 1. Audit failure fails closed (503) and issues no SSO session.
	pub.err = errors.New("outbox unavailable")
	begin1, err := svc.Begin(context.Background(), "t_test", "google", "/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	fixture.capture(begin1.RedirectURL)
	u1, _ := url.Parse(begin1.RedirectURL)
	state1 := u1.Query().Get("state")
	req1 := httptest.NewRequest(http.MethodGet, "/api/v1/federation/google/callback?code=c1&state="+state1, nil)
	if _, _, _, err := svc.Callback(context.Background(), "t_test", "google", state1, req1, false); err == nil {
		t.Fatal("expected 503 when audit persistence fails")
	} else {
		var apiErr *response.APIError
		if !errors.As(err, &apiErr) || apiErr.Code != response.CodeStateUnavailable {
			t.Fatalf("err = %v, want 503 STATE_UNAVAILABLE", err)
		}
	}

	// 2. Succeeding audit records trusted actor/methods and delivers the session.
	pub.err = nil
	begin2, err := svc.Begin(context.Background(), "t_test", "google", "/dashboard")
	if err != nil {
		t.Fatal(err)
	}
	fixture.capture(begin2.RedirectURL)
	u2, _ := url.Parse(begin2.RedirectURL)
	state2 := u2.Query().Get("state")
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/federation/google/callback?code=c2&state="+state2, nil)
	gotUser, issued, returnTo, err := svc.Callback(context.Background(), "t_test", "google", state2, req2, false)
	if err != nil || gotUser == nil || issued.Session == nil || returnTo != "/dashboard" {
		t.Fatalf("Callback = %v %+v %q %v", gotUser, issued, returnTo, err)
	}
	if len(pub.events) != 1 {
		t.Fatalf("audit events = %d, want 1", len(pub.events))
	}
	var ev notify.AuditEvent
	if err := json.Unmarshal(pub.events[0].Payload, &ev); err != nil {
		t.Fatal(err)
	}
	if ev.ActorID != "u_fed" || ev.Action != "login" || ev.Outcome != "success" || ev.TenantID != "t_test" {
		t.Fatalf("audit event = %+v", ev)
	}
}

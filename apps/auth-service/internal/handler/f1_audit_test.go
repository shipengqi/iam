package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type auditPublisher struct {
	events []mq.Event
	err    error
}

func (p *auditPublisher) Publish(_ context.Context, topic string, event mq.Event) error {
	if p.err != nil {
		return p.err
	}
	if topic != "audit" {
		return errors.New("unexpected topic")
	}
	p.events = append(p.events, event)
	return nil
}

func TestF1LoginAuditUsesTrustedActorAndTenant(t *testing.T) {
	pub := &auditPublisher{}
	r := &Router{auditor: notify.NewAuditor(pub)}
	ctx := domain.WithTenant(context.Background(), "t_f1")
	req := httptest.NewRequest("POST", "/api/v1/auth/login", nil)
	req.RemoteAddr = "192.0.2.10:54321"
	req.Header.Set("User-Agent", "f1-test")

	if err := r.auditLogin(ctx, "u_trusted", "", "success", req, nil); err != nil {
		t.Fatal(err)
	}
	if len(pub.events) != 1 {
		t.Fatalf("published %d events", len(pub.events))
	}
	event := pub.events[0]
	if event.ID == "" || event.TenantID != "t_f1" || event.Type != mq.EventAuditLogged {
		t.Fatalf("envelope = %+v", event)
	}
	var audit notify.AuditEvent
	if err := decodeEvent(event, &audit); err != nil {
		t.Fatal(err)
	}
	if audit.ActorID != "u_trusted" || audit.Action != "login" || audit.Outcome != "success" ||
		audit.IP != "192.0.2.10" || audit.UserAgent != "f1-test" {
		t.Fatalf("audit = %+v", audit)
	}
}

func TestF1LoginAuditFailsClosedWhenPersistenceUnavailable(t *testing.T) {
	pub := &auditPublisher{err: errors.New("db unavailable")}
	r := &Router{auditor: notify.NewAuditor(pub)}
	ctx := domain.WithTenant(context.Background(), "t_f1")
	req := httptest.NewRequest("POST", "/api/v1/auth/login", nil)
	err := r.auditLogin(ctx, "", "attempted-user", "failure", req, map[string]any{"reason": "invalid_credentials"})
	var api *response.APIError
	if !errors.As(err, &api) || api.HTTPStatus != 503 {
		t.Fatalf("expected 503 API error, got %v", err)
	}
}

func decodeEvent(event mq.Event, dst any) error {
	return json.Unmarshal(event.Payload, dst)
}

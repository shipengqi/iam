package consumer_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/worker/internal/consumer"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/sms"
)

type fakeAuditSink struct {
	mu     sync.Mutex
	events []notify.AuditEvent
	err    error
}

func (s *fakeAuditSink) SaveAudit(_ context.Context, e notify.AuditEvent, _ mq.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	s.events = append(s.events, e)
	return nil
}
func (s *fakeAuditSink) Count() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.events) }

type fakeWebhookStore struct {
	subs []consumer.WebhookSubscription
	err  error
}

func (s *fakeWebhookStore) ActiveSubscriptions(context.Context, string) ([]consumer.WebhookSubscription, error) {
	return s.subs, s.err
}

func payload(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDispatchAuditAndFanoutWebhook(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer srv.Close()

	audit := &fakeAuditSink{}
	store := &fakeWebhookStore{subs: []consumer.WebhookSubscription{{
		ID: "wh_1", TenantID: "t_1", URL: srv.URL, Secret: "s", Events: []string{"audit.*"},
	}}}
	d := &consumer.Dispatcher{
		Audit: audit, Webhooks: store,
		Deliverer: consumer.NewDeliverer(nil, 1, 0),
	}
	event := mq.Event{
		Type: mq.EventAuditLogged, TenantID: "t_1", Payload: payload(t, notify.AuditEvent{
			ID: "a_1", Action: "login", Outcome: "success",
		}),
	}
	if err := d.Handle(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if audit.Count() != 1 || audit.events[0].TenantID != "t_1" || audit.events[0].ID != "a_1" {
		t.Fatalf("audit events = %+v", audit.events)
	}
	if hits != 1 {
		t.Fatalf("webhook hits = %d", hits)
	}
}

func TestDispatchDomainChangeAsAudit(t *testing.T) {
	audit := &fakeAuditSink{}
	d := &consumer.Dispatcher{Audit: audit}
	event := mq.Event{
		ID: "evt_uow_1", Type: "domain.changed", TenantID: "t_1",
		Payload: payload(t, map[string]any{
			"action": "user.create", "actor_id": "u_admin", "identity_tenant_id": "t_1",
			"operation_id": "op_1", "outcome": "committed",
			"affected": []string{"u_new"}, "version": int64(7),
		}),
		OccurredAt: time.Now().UTC(),
	}
	if err := d.Handle(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if audit.Count() != 1 {
		t.Fatalf("audit count = %d", audit.Count())
	}
	got := audit.events[0]
	if got.ID != "evt_uow_1" || got.ActorID != "u_admin" || got.Action != "user.create" ||
		got.Resource != "u_new" || got.Outcome != "committed" || got.TenantID != "t_1" {
		t.Fatalf("audit = %+v", got)
	}
	if got.Details["identity_tenant_id"] != "t_1" || got.Details["operation_id"] != "op_1" {
		t.Fatalf("details = %+v", got.Details)
	}
}

func TestDispatchDomainChangeDetailsFromCodecAndLegacy(t *testing.T) {
	encoded, err := mq.EncodeDomainChange(mq.DomainChange{
		Action: "user.create", ActorID: "u_admin", IdentityTenantID: "t_1",
		OperationID: "op_1", Affected: []string{"u_new"}, Version: 7,
		Reload: false, TenantID: "t_1",
	})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		payload json.RawMessage
	}{
		{name: "producer codec", payload: encoded},
		{
			name:    "legacy outbox row",
			payload: json.RawMessage(`{"action":"user.create","actor_id":"u_admin","identity_tenant_id":"t_1","operation_id":"op_1","affected":["u_new"],"version":7}`),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			audit := &fakeAuditSink{}
			d := &consumer.Dispatcher{Audit: audit}
			event := mq.Event{
				ID: "evt_codec_1", Type: mq.EventDomainChanged, TenantID: "t_1",
				Payload: tt.payload, OccurredAt: time.Now().UTC(),
			}
			if err := d.Handle(context.Background(), event); err != nil {
				t.Fatal(err)
			}
			if audit.Count() != 1 {
				t.Fatalf("audit count = %d", audit.Count())
			}
			got := audit.events[0]
			wantDetails := map[string]any{
				"policy_version":     int64(7),
				"identity_tenant_id": "t_1",
				"operation_id":       "op_1",
			}
			if len(got.Details) != len(wantDetails) {
				t.Fatalf("details = %+v, want %+v", got.Details, wantDetails)
			}
			for key, want := range wantDetails {
				if got.Details[key] != want {
					t.Fatalf("details[%q] = %v, want %v", key, got.Details[key], want)
				}
			}
			if got.Outcome != "committed" || got.Resource != "u_new" || got.Action != "user.create" {
				t.Fatalf("audit = %+v", got)
			}
		})
	}
}

func TestDispatchNotification(t *testing.T) {
	mailer := &mail.NoopMailer{}
	d := &consumer.Dispatcher{Mailer: mailer}
	note := notify.Notification{
		TenantID: "t_1", Channel: "email", To: "a@example.com", Subject: "Welcome", Template: "welcome",
		Data: map[string]string{"body": "hello"},
	}
	if err := d.Handle(context.Background(), mq.Event{Type: mq.EventNotification, Payload: payload(t, note)}); err != nil {
		t.Fatal(err)
	}
	if mailer.Count() != 1 || mailer.Messages[0].Body != "hello" {
		t.Fatalf("mails = %+v", mailer.Messages)
	}
}

func TestDispatchSMSNotification(t *testing.T) {
	sender := &sms.NoopSender{}
	d := &consumer.Dispatcher{SMS: sender}
	note := notify.Notification{
		TenantID: "t_1", Channel: "sms", To: "13800138000", Template: "SMS_001",
		Data: map[string]string{"sign_name": "IAM", "params": `{"code":"654321"}`},
	}
	if err := d.Handle(context.Background(), mq.Event{Type: mq.EventNotification, Payload: payload(t, note)}); err != nil {
		t.Fatal(err)
	}
	if sender.Count() != 1 || sender.Messages[0].Params["code"] != "654321" {
		t.Fatalf("sms = %+v", sender.Messages)
	}
}

func TestDispatchWebhookDelivery(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer srv.Close()
	d := &consumer.Dispatcher{Deliverer: consumer.NewDeliverer(nil, 1, 0)}
	delivery := consumer.WebhookDelivery{
		Webhook: consumer.WebhookSubscription{ID: "wh_1", URL: srv.URL, Secret: "s", Events: []string{"*"}},
		Event:   mq.Event{Type: "user.changed", TenantID: "t_1"},
	}
	if err := d.Handle(context.Background(), mq.Event{Type: mq.EventWebhook, Payload: payload(t, delivery)}); err != nil {
		t.Fatal(err)
	}
	if hits != 1 {
		t.Fatalf("hits = %d", hits)
	}
}

func TestDispatchRejectsBadPayloadAndUnknownType(t *testing.T) {
	d := &consumer.Dispatcher{}
	if err := d.Handle(context.Background(), mq.Event{Type: mq.EventAuditLogged, Payload: json.RawMessage(`{`)}); err == nil {
		t.Fatal("bad audit payload should fail")
	}
	if err := d.Handle(context.Background(), mq.Event{Type: "unknown"}); err == nil {
		t.Fatal("unknown event type should fail")
	}
	if err := d.Handle(context.Background(), mq.Event{Type: mq.EventNotification, Payload: payload(t, notify.Notification{Channel: "sms", TenantID: "t_1", To: "x"})}); err == nil {
		t.Fatal("sms provider missing should fail")
	}
}

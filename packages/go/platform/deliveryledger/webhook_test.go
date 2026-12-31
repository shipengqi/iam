package deliveryledger_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/deliveryledger"
	"github.com/iam-platform/iam/packages/go/platform/mq"
)

func TestWebhookCatalogAndMatching(t *testing.T) {
	for _, pattern := range []string{"*", "audit.*", "domain.*", "webhook.*", mq.EventAuditLogged, mq.EventDomainChanged, mq.EventWebhook} {
		if !deliveryledger.SupportsSubscription(pattern) {
			t.Errorf("supported pattern rejected: %q", pattern)
		}
	}
	for _, eventType := range []string{mq.EventNotification, mq.EventPolicyChanged, "audit.unknown", "domain.unknown", "user.changed", ""} {
		if deliveryledger.SupportsSubscription(eventType) {
			t.Errorf("unsupported subscription accepted: %q", eventType)
		}
		for _, pattern := range []string{"*", "audit.*", "domain.*", eventType} {
			if deliveryledger.MatchEvent([]string{pattern}, eventType) {
				t.Errorf("unsupported event %q matched %q", eventType, pattern)
			}
		}
	}
	if !deliveryledger.MatchEvent([]string{"audit.*"}, mq.EventAuditLogged) ||
		deliveryledger.MatchEvent([]string{"audit.*"}, mq.EventDomainChanged) ||
		deliveryledger.MatchEvent(nil, mq.EventAuditLogged) {
		t.Fatal("event filtering changed")
	}
	// A caller cannot add sensitive event types to the shared catalog.
	catalog := deliveryledger.WebhookEventTypes()
	catalog[0] = mq.EventNotification
	if deliveryledger.MatchEvent([]string{"*"}, mq.EventNotification) || !deliveryledger.MatchEvent([]string{"*"}, mq.EventAuditLogged) {
		t.Fatal("caller mutated shared catalog")
	}
}

func TestDeliveryRecordWireFields(t *testing.T) {
	at := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	row := deliveryledger.DeliveryRecord{
		ID: "dr_1", TenantID: "t_1", EventID: "evt_1", Kind: "webhook",
		TargetKey: "key", Target: "wh_1", Status: deliveryledger.DeliverySucceeded,
		Attempts: 1, NextAttemptAt: at, CreatedAt: at, UpdatedAt: at,
	}
	body, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"id", "tenant_id", "event_id", "kind", "target_key", "target", "status", "attempts", "next_attempt_at", "created_at", "updated_at"} {
		if _, ok := fields[name]; !ok {
			t.Errorf("missing field %q in %s", name, body)
		}
	}
	if len(fields) != 11 {
		t.Fatalf("unexpected response fields: %s", body)
	}
	message := "delivery failed"
	row.LastError = &message
	body, err = json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(body, &fields); err != nil || string(fields["last_error"]) != `"delivery failed"` {
		t.Fatalf("last_error lost: %s, %v", body, err)
	}
}

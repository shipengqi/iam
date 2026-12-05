package consumer_test

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/worker/internal/consumer"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/auditchain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mq"
)

// codecTestEvent returns a fixed event so the encoding tests are reproducible.
func codecTestEvent() notify.AuditEvent {
	return notify.AuditEvent{
		ID: "audit_1", TenantID: "t_1", ActorID: "u1", Action: "login",
		Resource: "auth", Outcome: "success", IP: "127.0.0.1", UserAgent: "ua",
		OccurredAt: time.Unix(1700000000, 123456789).UTC(),
		Details:    map[string]any{"ip": "127.0.0.1", "attempt": float64(7)},
	}
}

func TestAuditCodecHashDeterministic(t *testing.T) {
	codec := auditchain.Codec{}
	event := codecTestEvent()
	a := codec.Hash("prev", event)
	b := codec.Hash("prev", event)
	if a != b || len(a) != 64 {
		t.Fatalf("hash = %q / %q", a, b)
	}
	if codec.Hash("other", event) == a {
		t.Fatal("previous hash must affect chain node")
	}
	changed := event
	changed.Outcome = "failure"
	if codec.Hash("prev", changed) == a {
		t.Fatal("event content must affect chain node")
	}
	nilDetails := event
	nilDetails.Details = nil
	emptyDetails := event
	emptyDetails.Details = map[string]any{}
	if codec.Hash("prev", nilDetails) != codec.Hash("prev", emptyDetails) {
		t.Fatal("nil details must canonicalise to {}")
	}
}

func TestAuditCodecEncodeDecodeRoundTrip(t *testing.T) {
	codec := auditchain.Codec{}
	event := codecTestEvent()
	row, err := codec.Encode(event)
	if err != nil {
		t.Fatal(err)
	}
	if row.EventID != event.ID || row.TenantID != event.TenantID || row.ActorID != event.ActorID ||
		row.Action != event.Action || row.Target != event.Resource || row.IP != event.IP ||
		row.UserAgent != event.UserAgent || row.ActorType != "user" ||
		!row.CreatedAt.Equal(event.OccurredAt) {
		t.Fatalf("row = %+v", row)
	}
	var metadata map[string]any
	if err := json.Unmarshal([]byte(row.Metadata), &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata["outcome"] != event.Outcome {
		t.Fatalf("metadata outcome = %v", metadata["outcome"])
	}
	if metadata["occurred_at"] != event.OccurredAt.Format(time.RFC3339Nano) {
		t.Fatalf("metadata occurred_at = %v", metadata["occurred_at"])
	}
	if metadata["ip"] != "127.0.0.1" {
		t.Fatalf("business details must live in metadata: %v", metadata)
	}
	decoded, err := codec.Decode(row)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decoded, event) {
		t.Fatalf("round trip = %+v, want %+v", decoded, event)
	}
	event.ActorID = ""
	row, err = codec.Encode(event)
	if err != nil {
		t.Fatal(err)
	}
	if row.ActorType != "system" {
		t.Fatalf("actor type = %q", row.ActorType)
	}
}

func TestAuditCodecChainRecompute(t *testing.T) {
	codec := auditchain.Codec{}
	event := codecTestEvent()
	hash := codec.Hash("prev", event)
	row, err := codec.Encode(event)
	if err != nil {
		t.Fatal(err)
	}
	row.Sequence = 1
	row.Hash = hash
	got, err := codec.VerifyRow("prev", row)
	if err != nil || got != hash {
		t.Fatalf("recompute = %q, err = %v", got, err)
	}
	tampered := row
	tampered.Target = "rewritten"
	if _, err := codec.VerifyRow("prev", tampered); err == nil {
		t.Fatal("tampered row must fail verification")
	}
}

func TestAuditCodecLegacyAbsentDetailsHashedAsJSONNull(t *testing.T) {
	codec := auditchain.Codec{}
	event := codecTestEvent()
	event.Details = nil
	row, err := codec.Encode(event)
	if err != nil {
		t.Fatal(err)
	}
	row.Sequence = 1
	// Pre-F2 rows hashed an absent details map as JSON null.
	legacy := codec.HashLegacy("prev", event)
	if legacy == codec.Hash("prev", event) {
		t.Fatal("legacy null hash must differ from canonical {} hash")
	}
	row.Hash = legacy
	got, err := codec.VerifyRow("prev", row)
	if err != nil || got != legacy {
		t.Fatalf("pre-F2 legacy row must verify: got=%q err=%v", got, err)
	}
	// The same row hashed under the current {} rule must also verify.
	row.Hash = codec.Hash("prev", event)
	if _, err := codec.VerifyRow("prev", row); err != nil {
		t.Fatalf("current-encoding row must verify: %v", err)
	}
	// A row carrying business details must not fall back to the legacy hash.
	withDetails := codecTestEvent()
	rowWithDetails, err := codec.Encode(withDetails)
	if err != nil {
		t.Fatal(err)
	}
	rowWithDetails.Sequence = 1
	rowWithDetails.Hash = codec.HashLegacy("prev", withDetails)
	if _, err := codec.VerifyRow("prev", rowWithDetails); err == nil {
		t.Fatal("legacy hash must not match a row with business details")
	}
}

func TestGormAuditSinkValidation(t *testing.T) {
	sink := consumer.NewGormAuditSink(db.New(nil))
	if err := sink.SaveAudit(context.Background(), notify.AuditEvent{Action: "login"}, mq.Event{}); err == nil {
		t.Fatal("missing tenant should be rejected")
	}
	if err := sink.SaveAudit(context.Background(), notify.AuditEvent{TenantID: "t_1"}, mq.Event{}); err == nil {
		t.Fatal("missing action should be rejected")
	}
}

func TestAuditLogEventIDIndexTag(t *testing.T) {
	// 确保领域实体带有幂等键，防止迁移与模型漂移。
	field, ok := reflect.TypeOf(domain.AuditLog{}).FieldByName("EventID")
	if !ok {
		t.Fatal("AuditLog.EventID missing")
	}
	if !strings.Contains(string(field.Tag), "uniqueIndex:idx_audit_event") {
		t.Fatalf("tag = %s", field.Tag)
	}
}

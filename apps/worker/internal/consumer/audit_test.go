package consumer_test

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/worker/internal/consumer"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mq"
)

func TestAuditHashDeterministic(t *testing.T) {
	event := notify.AuditEvent{
		ID: "audit_1", TenantID: "t_1", ActorID: "u1", Action: "login",
		Resource: "auth", Outcome: "success", OccurredAt: time.Unix(1700000000, 0).UTC(),
		Details: map[string]any{"ip": "127.0.0.1"},
	}
	a := consumer.AuditHash("prev", event)
	b := consumer.AuditHash("prev", event)
	if a != b || len(a) != 64 {
		t.Fatalf("hash = %q / %q", a, b)
	}
	if consumer.AuditHash("other", event) == a {
		t.Fatal("previous hash must affect chain node")
	}
	event.Outcome = "failure"
	if consumer.AuditHash("prev", event) == a {
		t.Fatal("event content must affect chain node")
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

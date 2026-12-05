package accountrecovery

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"strings"
	"testing"
)

func TestManagementVerificationQueuesEmailAndAuditsActor(t *testing.T) {
	users := newTestUsers()
	users.add(&domain.User{ID: "u1", TenantID: "t1", Email: "alice@example.com", Status: "active"})
	svc, _, _, _ := newTestService(users)
	queue := &notify.NoopQueue{}
	svc.publisher, svc.auditor = queue, notify.NewAuditor(queue)
	ctx := domain.WithTenant(context.Background(), "t1")
	if err := svc.SendVerification(ctx, "u1", "admin1"); err != nil {
		t.Fatal(err)
	}
	if queue.Count() != 2 {
		t.Fatalf("expected intent audit and notification, got %d", queue.Count())
	}
	var audit notify.AuditEvent
	if err := json.Unmarshal(queue.Events[0].Payload, &audit); err != nil {
		t.Fatal(err)
	}
	if audit.ActorID != "admin1" || audit.Resource != "u1" || audit.Action != "account.verification_requested" {
		t.Fatalf("wrong audit: %+v", audit)
	}
	if strings.Contains(string(queue.Events[0].Payload), "alice@example.com") || strings.Contains(string(queue.Events[0].Payload), "token=") {
		t.Fatal("audit leaked recovery secrets")
	}
	var note notify.Notification
	if queue.Events[1].Type != mq.EventNotification {
		t.Fatal("not a notification")
	}
	if err := json.Unmarshal(queue.Events[1].Payload, &note); err != nil {
		t.Fatal(err)
	}
	if note.Subject != "验证你的邮箱" || note.Template != string(mail.KindEmailVerify) {
		t.Fatalf("subject/template = %q/%q, want rendered subject + template id", note.Subject, note.Template)
	}
	if !strings.Contains(note.Data["body"], "24 小时") || !strings.Contains(note.Data["body"], "tenant_id=t1") {
		t.Fatalf("wrong TTL or tenant link: %s", note.Data["body"])
	}
	queue.SetFail(true)
	err := svc.SendVerification(ctx, "u1", "admin1")
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.HTTPStatus != 503 {
		t.Fatalf("queue failure must not claim success: %v", err)
	}
}

func TestManagementVerificationRejectsCrossTenantAccount(t *testing.T) {
	users := newTestUsers()
	users.add(&domain.User{ID: "u1", TenantID: "other", Email: "alice@example.com", Status: "active"})
	svc, mailer, _, _ := newTestService(users)
	err := svc.SendVerification(domain.WithTenant(context.Background(), "t1"), "u1", "admin1")
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.HTTPStatus != 404 || mailer.Count() != 0 {
		t.Fatalf("cross-tenant verification must not deliver: %v", err)
	}
}

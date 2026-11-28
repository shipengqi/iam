package notify_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/sms"
)

func TestAuditorRecord(t *testing.T) {
	queue := &notify.NoopQueue{}
	a := notify.NewAuditor(queue)
	ctx := context.Background()

	err := a.Record(ctx, notify.AuditEvent{
		TenantID: "t_1", ActorID: "u1", Action: "login", Resource: "auth", Outcome: "success",
	})
	if err != nil {
		t.Fatal(err)
	}
	if queue.Count() != 1 {
		t.Fatalf("events = %d", queue.Count())
	}
	var ev mq.Event
	ev = queue.Events[0]
	if ev.Type != mq.EventAuditLogged || ev.TenantID != "t_1" {
		t.Fatalf("event = %+v", ev)
	}
	var audit notify.AuditEvent
	if err := json.Unmarshal(ev.Payload, &audit); err != nil {
		t.Fatal(err)
	}
	if audit.ID == "" || audit.OccurredAt.IsZero() {
		t.Fatal("id/timestamp not populated")
	}
}

func TestAuditorBuffersOnFailure(t *testing.T) {
	queue := &notify.NoopQueue{}
	queue.SetFail(true)
	a := notify.NewAuditor(queue)
	ctx := context.Background()

	_ = a.Record(ctx, notify.AuditEvent{TenantID: "t_1", Action: "login"})
	if a.Pending() != 1 {
		t.Fatalf("pending = %d", a.Pending())
	}
	// 恢复后 flush
	queue.SetFail(false)
	sent := a.Flush(ctx)
	if sent != 1 || a.Pending() != 0 {
		t.Fatalf("flush sent=%d pending=%d", sent, a.Pending())
	}
}

func TestAuditorNoQueue(t *testing.T) {
	a := notify.NewAuditor(nil)
	if err := a.Record(context.Background(), notify.AuditEvent{}); err != nil {
		t.Fatalf("no-queue should not fail: %v", err)
	}
}

func TestNotifierAsync(t *testing.T) {
	queue := &notify.NoopQueue{}
	n := notify.NewNotifier(nil, queue)
	err := n.Send(context.Background(), notify.Notification{
		TenantID: "t_1", Channel: "email", To: "a@example.com", Template: "welcome",
	})
	if err != nil {
		t.Fatal(err)
	}
	if queue.Count() != 1 {
		t.Fatalf("events = %d", queue.Count())
	}
	if queue.Events[0].Type != mq.EventNotification {
		t.Fatalf("type = %s", queue.Events[0].Type)
	}
}

func TestNotifierDirect(t *testing.T) {
	mailer := &mail.NoopMailer{}
	n := notify.NewNotifier(mailer, nil) // 无队列 → 同步发送
	err := n.Send(context.Background(), notify.Notification{
		TenantID: "t_1", Channel: "email", To: "a@example.com", Template: "welcome",
		Data: map[string]string{"body": "<h1>Welcome</h1>"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if mailer.Count() != 1 {
		t.Fatalf("mails = %d", mailer.Count())
	}
	if len(n.Sent()) != 1 {
		t.Fatalf("sent = %d", len(n.Sent()))
	}
}

func TestNotifierSMSDirect(t *testing.T) {
	sender := &sms.NoopSender{}
	n := notify.NewNotifierWithSMS(nil, sender, nil)
	err := n.Send(context.Background(), notify.Notification{
		TenantID: "t_1", Channel: "sms", To: "13800138000", Template: "SMS_001",
		Data: map[string]string{"sign_name": "IAM", "params": `{"code":"123456"}`},
	})
	if err != nil {
		t.Fatal(err)
	}
	if sender.Count() != 1 {
		t.Fatalf("sms count = %d", sender.Count())
	}
	msg := sender.Messages[0]
	if msg.Phone != "13800138000" || msg.TemplateCode != "SMS_001" || msg.SignName != "IAM" || msg.Params["code"] != "123456" {
		t.Fatalf("sms = %+v", msg)
	}
	if len(n.Sent()) != 1 {
		t.Fatalf("sent = %d", len(n.Sent()))
	}
}

func TestNotifierSMSAsync(t *testing.T) {
	queue := &notify.NoopQueue{}
	n := notify.NewNotifier(nil, queue)
	err := n.Send(context.Background(), notify.Notification{
		TenantID: "t_1", Channel: "sms", To: "13800138000", Template: "SMS_001",
	})
	if err != nil || queue.Count() != 1 {
		t.Fatalf("err=%v count=%d", err, queue.Count())
	}
	// 无队列时缺少 sender 应显式报错，而不是静默丢弃。
	direct := notify.NewNotifier(nil, nil)
	if err := direct.Send(context.Background(), notify.Notification{
		TenantID: "t_1", Channel: "sms", To: "13800138000", Template: "SMS_001",
	}); err == nil {
		t.Fatal("missing sms sender should fail")
	}
}

func TestToSMSMessageBadParams(t *testing.T) {
	_, err := notify.ToSMSMessage(notify.Notification{
		To: "13800138000", Template: "SMS_001", Data: map[string]string{"params": "{"},
	})
	if err == nil {
		t.Fatal("invalid params JSON should fail")
	}
}

func TestNotifierValidation(t *testing.T) {
	n := notify.NewNotifier(nil, nil)
	if err := n.Send(context.Background(), notify.Notification{}); err == nil {
		t.Fatal("empty notification should fail")
	}
}

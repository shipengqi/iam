package notify_test

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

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
		ID: "audit_1", TenantID: "t_1", ActorID: "u1", Action: "login", Resource: "auth", Outcome: "success",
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
	if ev.ID != audit.ID || ev.OccurredAt.IsZero() || ev.OccurredAt.Location() != time.UTC {
		t.Fatalf("published envelope = %+v", ev)
	}
}

func TestAuditorBuffersOnFailure(t *testing.T) {
	queue := &notify.NoopQueue{}
	queue.SetFail(true)
	a := notify.NewAuditor(queue)
	ctx := context.Background()

	_ = a.Record(ctx, notify.AuditEvent{ID: "audit_retry", TenantID: "t_1", Action: "login"})
	if a.Pending() != 1 {
		t.Fatalf("pending = %d", a.Pending())
	}
	// 恢复后 flush
	queue.SetFail(false)
	sent := a.Flush(ctx)
	if sent != 1 || a.Pending() != 0 {
		t.Fatalf("flush sent=%d pending=%d", sent, a.Pending())
	}
	if queue.Events[0].ID != "audit_retry" {
		t.Fatalf("retry changed the event identity: %+v", queue.Events[0])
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
	note := notify.Notification{
		ID: "note_1", TenantID: "t_1", Channel: "email", To: "a@example.com", Subject: "Welcome", Template: "welcome",
	}
	if err := n.Send(context.Background(), note); err != nil {
		t.Fatal(err)
	}
	// 重试同一个事实必须复用同一信封，消费者才能按 event_id 去重。
	if err := n.Send(context.Background(), note); err != nil {
		t.Fatal(err)
	}
	if queue.Count() != 2 {
		t.Fatalf("events = %d", queue.Count())
	}
	for _, event := range queue.Events {
		if event.Type != mq.EventNotification || event.ID != note.ID {
			t.Fatalf("published envelope = %+v", event)
		}
		if event.OccurredAt.IsZero() || event.OccurredAt.Location() != time.UTC {
			t.Fatalf("published envelope time = %+v", event.OccurredAt)
		}
	}
}

func TestNotifierDurablePublishRequiresID(t *testing.T) {
	n := notify.NewNotifier(nil, &notify.NoopQueue{})
	if err := n.Send(context.Background(), notify.Notification{
		TenantID: "t_1", Channel: "email", To: "a@example.com", Subject: "Welcome", Template: "welcome",
	}); err == nil {
		t.Fatal("direct publish without an explicit ID must fail closed")
	}
}

func TestAuditorDurablePublishRequiresID(t *testing.T) {
	a := notify.NewAuditor(&notify.NoopQueue{})
	if err := a.Record(context.Background(), notify.AuditEvent{TenantID: "t_1", Action: "login"}); err == nil {
		t.Fatal("durable audit without an explicit ID must fail closed")
	}
}

func TestNotifierDirect(t *testing.T) {
	mailer := &mail.NoopMailer{}
	n := notify.NewNotifier(mailer, nil) // 无队列 → 同步发送
	n.SetRecordSent(true)
	err := n.Send(context.Background(), notify.Notification{
		TenantID: "t_1", Channel: "email", To: "a@example.com", Subject: "Welcome", Template: "welcome",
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

func TestNotifierDirectDoesNotRetainByDefault(t *testing.T) {
	mailer := &mail.NoopMailer{}
	n := notify.NewNotifier(mailer, nil)
	err := n.Send(context.Background(), notify.Notification{
		TenantID: "t_1", Channel: "email", To: "a@example.com", Subject: "OTP", Template: "otp",
		Data: map[string]string{"body": "code=123456"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if mailer.Count() != 1 {
		t.Fatalf("mails = %d", mailer.Count())
	}
	if got := n.Sent(); len(got) != 0 {
		t.Fatalf("default notifier retained %d sent notifications", len(got))
	}
}

func TestNotifierSMSDirect(t *testing.T) {
	sender := &sms.NoopSender{}
	n := notify.NewNotifierWithSMS(nil, sender, nil)
	n.SetRecordSent(true)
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

func TestNotifierSetSMSSenderConcurrentWithDirectSend(t *testing.T) {
	sender := &sms.NoopSender{}
	n := notify.NewNotifierWithSMS(nil, sender, nil)
	ctx := context.Background()
	note := notify.Notification{
		TenantID: "t_1", Channel: "sms", To: "13800138000", Template: "SMS_001",
		Data: map[string]string{"sign_name": "IAM", "params": `{"code":"123456"}`},
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			n.SetSMSSender(sender)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			if err := n.Send(ctx, note); err != nil {
				t.Errorf("send: %v", err)
				return
			}
		}
	}()
	wg.Wait()
}

func TestAuditorBufferIsBounded(t *testing.T) {
	queue := &notify.NoopQueue{}
	queue.SetFail(true)
	a := notify.NewAuditorWithBufferLimit(queue, 3)
	ctx := context.Background()
	for i := 1; i <= 10; i++ {
		_ = a.Record(ctx, notify.AuditEvent{
			ID: "audit_" + string(rune('0'+i%10)), TenantID: "t_1", Action: "login",
		})
	}
	if a.Pending() != 3 {
		t.Fatalf("pending = %d, want capped at 3", a.Pending())
	}
	queue.SetFail(false)
	if sent := a.Flush(ctx); sent != 3 {
		t.Fatalf("flush sent = %d, want 3", sent)
	}
	if a.Pending() != 0 {
		t.Fatalf("pending after flush = %d", a.Pending())
	}
	if queue.Count() != 3 {
		t.Fatalf("events = %d, want 3", queue.Count())
	}
}

func TestAuditorDefaultBufferIsBounded(t *testing.T) {
	queue := &notify.NoopQueue{}
	queue.SetFail(true)
	a := notify.NewAuditor(queue)
	ctx := context.Background()
	for i := 0; i < 1000; i++ {
		_ = a.Record(ctx, notify.AuditEvent{TenantID: "t_1", Action: "login", ID: "audit_" + time.Now().String()})
	}
	if a.Pending() > 256 {
		t.Fatalf("pending = %d, default buffer must be bounded", a.Pending())
	}
}

func TestNotifierSMSAsync(t *testing.T) {
	queue := &notify.NoopQueue{}
	n := notify.NewNotifier(nil, queue)
	err := n.Send(context.Background(), notify.Notification{
		ID: "note_sms", TenantID: "t_1", Channel: "sms", To: "13800138000", Template: "SMS_001",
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

package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/platform/mq"
)

type capturingEventReporter struct {
	calls []struct {
		tenantID, userID, action string
		err                      error
	}
}

func (r *capturingEventReporter) Degraded(_ context.Context, tenantID, userID, action string, err error) {
	r.calls = append(r.calls, struct {
		tenantID, userID, action string
		err                      error
	}{tenantID, userID, action, err})
}

type failingPublisher struct{ err error }

func (p failingPublisher) PublishUserChanged(context.Context, string, string, string) error {
	return p.err
}

func TestUserEventPublisherPublishesUserChanged(t *testing.T) {
	queue := mq.NewMemoryQueue(4)
	defer queue.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	received := make(chan mq.Event, 1)
	if err := queue.Subscribe(ctx, service.UserEventTopic, "test", func(_ context.Context, ev mq.Event) error {
		received <- ev
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	pub := service.NewUserEventPublisher(queue)
	if err := pub.PublishUserChanged(ctx, "t_1", "u_1", "phone_changed"); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-received:
		if ev.Type != mq.EventUserChanged || ev.TenantID != "t_1" || ev.ID == "" {
			t.Fatalf("event = %+v", ev)
		}
		var payload service.UserChangedPayload
		if err := json.Unmarshal(ev.Payload, &payload); err != nil {
			t.Fatal(err)
		}
		if payload.TenantID != "t_1" || payload.UserID != "u_1" || payload.Action != "phone_changed" {
			t.Fatalf("payload = %+v", payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no user.changed event received")
	}
}

func TestUserEventPublisherWithoutQueueFails(t *testing.T) {
	pub := service.NewUserEventPublisher(nil)
	if err := pub.PublishUserChanged(context.Background(), "t_1", "u_1", "deleted"); !errors.Is(err, service.ErrUserEventUnavailable) {
		t.Fatalf("err = %v", err)
	}
}

// 事件投递是非关键步骤：失败不阻断写库，但必须经 Reporter 留痕（不得静默吞掉）。
func TestUserEventPublishFailureIsReportedNotFatal(t *testing.T) {
	svc, _, _ := newUserService()
	u, err := svc.Create(userCtx(), service.UserCreateInput{Phone: "13800000011", Password: "Str0ng!Pass"})
	if err != nil {
		t.Fatal(err)
	}
	pubErr := errors.New("mq down")
	svc.SetEventPublisher(failingPublisher{err: pubErr})
	reporter := &capturingEventReporter{}
	svc.SetEventReporter(reporter)

	got, err := svc.SetStatus(userCtx(), u.ID, "suspended")
	if err != nil || got.Status != "suspended" {
		t.Fatalf("suspension must succeed despite event failure: %+v %v", got, err)
	}
	if len(reporter.calls) != 1 {
		t.Fatalf("reporter calls = %+v", reporter.calls)
	}
	call := reporter.calls[0]
	if call.tenantID != u.TenantID || call.userID != u.ID || call.action != "suspended" || !errors.Is(call.err, pubErr) {
		t.Fatalf("reporter call = %+v", call)
	}
}

// 生产装配路径：真实 publisher + 服务，绑手机号后必须经 MQ 发出事件。
func TestUserServiceWiresRealPublisher(t *testing.T) {
	queue := mq.NewMemoryQueue(4)
	defer queue.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	received := make(chan mq.Event, 1)
	if err := queue.Subscribe(ctx, service.UserEventTopic, "test", func(_ context.Context, ev mq.Event) error {
		received <- ev
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	svc, _, _ := newUserService()
	svc.SetEventPublisher(service.NewUserEventPublisher(queue))
	u, err := svc.Create(userCtx(), service.UserCreateInput{Phone: "13800000012", Password: "Str0ng!Pass"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.BindPhone(userCtx(), u.ID, "13900000012"); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-received:
		var payload service.UserChangedPayload
		_ = json.Unmarshal(ev.Payload, &payload)
		if payload.Action != "phone_changed" || payload.UserID != u.ID {
			t.Fatalf("payload = %+v", payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("phone change must publish user.changed")
	}
}

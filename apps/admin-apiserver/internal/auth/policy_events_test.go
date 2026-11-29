package auth_test

import (
	"context"
	"encoding/json"
	"testing"

	internalauth "github.com/iam-platform/iam/apps/admin-apiserver/internal/auth"
	"github.com/iam-platform/iam/packages/go/platform/mq"
)

// recordQueue 记录发布的事件，不真正投递（admin 只负责发布，失效由 auth-service 消费）。
type recordQueue struct {
	topic  string
	event  mq.Event
	called int
}

func (q *recordQueue) Publish(_ context.Context, topic string, event mq.Event) error {
	q.called++
	q.topic, q.event = topic, event
	return nil
}
func (q *recordQueue) Subscribe(context.Context, string, string, mq.Handler) error { return nil }
func (q *recordQueue) Close() error                                                 { return nil }

// TestPolicyEventPublishedForAuthService 验证 admin 策略变更后广播 policy.changed，
// 事件携带租户与 affected；auth-service 各实例据此失效自己的策略快照。
// 这是 admin 侧在集中鉴权架构下对策略变更的唯一职责。
func TestPolicyEventPublishedForAuthService(t *testing.T) {
	q := &recordQueue{}
	publisher := internalauth.NewPolicyEventPublisher(q)
	if err := publisher.Publish(context.Background(), "t_1", "role_1", "user_1"); err != nil {
		t.Fatal(err)
	}
	if q.called != 1 {
		t.Fatalf("publish calls = %d, want 1", q.called)
	}
	if q.topic != "policy" {
		t.Fatalf("topic = %q, want policy", q.topic)
	}
	if q.event.Type != mq.EventPolicyChanged || q.event.TenantID != "t_1" {
		t.Fatalf("event = %+v", q.event)
	}
	var payload mq.PolicyChangedPayload
	if err := json.Unmarshal(q.event.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.TenantID != "t_1" || !payload.Reload || len(payload.Affected) != 2 {
		t.Fatalf("payload = %+v", payload)
	}
	if payload.Affected[0] != "role_1" || payload.Affected[1] != "user_1" {
		t.Fatalf("affected = %v", payload.Affected)
	}
}

// TestPolicyEventNoTenantIsNoop 无租户时不发布（避免污染所有 auth 实例的快照）。
func TestPolicyEventNoTenantIsNoop(t *testing.T) {
	q := &recordQueue{}
	publisher := internalauth.NewPolicyEventPublisher(q)
	if err := publisher.Publish(context.Background(), "", "role_1"); err != nil {
		t.Fatal(err)
	}
	if q.called != 0 {
		t.Fatalf("publish calls = %d, want 0", q.called)
	}
}

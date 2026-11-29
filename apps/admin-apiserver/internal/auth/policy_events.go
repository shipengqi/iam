package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/mq"
)

// PolicyTopic 是策略变更广播主题；worker 不订阅该主题，避免与审计/通知消费者混淆。
const PolicyTopic = "policy"

// PolicyEventPublisher 发布策略变更事件（角色/权限/组织/ABAC 策略）。
type PolicyEventPublisher struct {
	queue mq.Queue
}

func NewPolicyEventPublisher(queue mq.Queue) *PolicyEventPublisher {
	return &PolicyEventPublisher{queue: queue}
}

func (p *PolicyEventPublisher) Publish(ctx context.Context, tenantID string, affected ...string) error {
	if p == nil || p.queue == nil || tenantID == "" {
		return nil
	}
	buf := make([]byte, 8)
	_, _ = rand.Read(buf)
	payload, err := json.Marshal(mq.PolicyChangedPayload{
		TenantID: tenantID, Version: 1, Affected: affected, Reload: true,
	})
	if err != nil {
		return err
	}
	return p.queue.Publish(ctx, PolicyTopic, mq.Event{
		ID: "evt_" + hex.EncodeToString(buf), Type: mq.EventPolicyChanged,
		TenantID: tenantID, Payload: payload, OccurredAt: time.Now().UTC(),
	})
}

// StartPolicyInvalidator 订阅策略变更，经统一 SnapshotFreshness seam 失效本实例所有快照。
// target 只需满足 SnapshotInvalidator——单个 Enforcer 是一个 adapter，
// 聚合了 Enforcer + ABAC 等的 SnapshotFreshness 也是一个 adapter。
// 使用独立消费组，每个 admin 实例都会收到（fan-out），与 worker 的审计/通知组隔离。
func StartPolicyInvalidator(ctx context.Context, queue mq.Queue, target SnapshotInvalidator, group string) error {
	if queue == nil || target == nil {
		return nil
	}
	if group == "" {
		group = "iam-admin"
	}
	return queue.Subscribe(ctx, PolicyTopic, group, func(_ context.Context, event mq.Event) error {
		if event.Type != mq.EventPolicyChanged || event.TenantID == "" {
			return nil
		}
		target.Invalidate(event.TenantID)
		slog.Info("policy snapshot invalidated", "tenant", event.TenantID, "event", event.ID)
		return nil
	})
}

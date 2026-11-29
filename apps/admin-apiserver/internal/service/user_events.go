package service

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/mq"
)

// UserEventTopic 是用户变更广播主题。停用/删除/改绑后其他实例据此清会话；
// 与 policy / audit / notification 主题隔离，避免消费者误收。
const UserEventTopic = "user"

// ErrUserEventUnavailable 表示发布器未正确接线（queue 为空）。
var ErrUserEventUnavailable = errors.New("service: user event publisher is not configured")

// UserChangedPayload 是 EventUserChanged 的载荷。
type UserChangedPayload struct {
	TenantID string `json:"tenant_id"`
	UserID   string `json:"user_id"`
	Action   string `json:"action"` // suspended / deleted / phone_changed / ...
}

// UserEventPublisher 把用户变更事件投递到 MQ，供其余实例清理会话缓存。
// 与 PolicyEventPublisher 同形：payload 只带定位信息与动作，消费方自行决定清理范围。
type UserEventPublisher struct {
	queue mq.Queue
}

func NewUserEventPublisher(queue mq.Queue) *UserEventPublisher {
	return &UserEventPublisher{queue: queue}
}

func (p *UserEventPublisher) PublishUserChanged(ctx context.Context, tenantID, userID, action string) error {
	if p == nil || p.queue == nil {
		return ErrUserEventUnavailable
	}
	if tenantID == "" || userID == "" {
		return errors.New("service: user event requires tenant and user")
	}
	payload, err := json.Marshal(UserChangedPayload{TenantID: tenantID, UserID: userID, Action: action})
	if err != nil {
		return err
	}
	return p.queue.Publish(ctx, UserEventTopic, mq.Event{
		ID:         newID("evt"),
		Type:       mq.EventUserChanged,
		TenantID:   tenantID,
		Version:    1,
		Payload:    payload,
		OccurredAt: time.Now().UTC(),
	})
}

var _ EventPublisher = (*UserEventPublisher)(nil)

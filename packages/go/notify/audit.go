// Package notify 提供审计日志与通知发送能力。
package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/mq"
)

// AuditEvent 结构化审计事件（不可变，写入后不修改）。
type AuditEvent struct {
	ID         string         `json:"id"`
	TenantID   string         `json:"tenant_id"`
	ActorID    string         `json:"actor_id"` // 操作者
	Action     string         `json:"action"`   // login / user.create / role.bind ...
	Resource   string         `json:"resource"` // 目标资源
	Outcome    string         `json:"outcome"`  // success / failure
	IP         string         `json:"ip,omitempty"`
	UserAgent  string         `json:"user_agent,omitempty"`
	Details    map[string]any `json:"details,omitempty"`
	OccurredAt time.Time      `json:"occurred_at"`
}

// Publisher 是审计事件的交付 seam。生产用 outbox.Writer 先持久事实，
// 测试与历史装配可继续使用 mq.Queue。
type Publisher interface {
	Publish(ctx context.Context, topic string, event mq.Event) error
}

// Auditor 记录审计事件，经交付 seam 异步投递（不阻塞业务主流程）。
type Auditor struct {
	queue Publisher
	mu    sync.Mutex
	buf   []AuditEvent // 投递失败时的内存缓冲（生产应落库）
}

func NewAuditor(queue Publisher) *Auditor {
	return &Auditor{queue: queue}
}

// Record 记录审计事件。队列未配置时仅丢弃（开发环境）。
func (a *Auditor) Record(ctx context.Context, event AuditEvent) error {
	// The audit fact's ID belongs to its producer: retries and Flush must
	// reuse it so the worker's receipt dedupe (ADR-0011) stays meaningful.
	if a.queue != nil && event.ID == "" {
		return fmt.Errorf("notify: audit event ID required for durable publish")
	}
	if event.OccurredAt.IsZero() {
		event.OccurredAt = time.Now().UTC()
	} else {
		event.OccurredAt = event.OccurredAt.UTC()
	}
	if a.queue == nil {
		return nil
	}
	payload, err := json.Marshal(event)
	if err != nil {
		return err
	}
	wrapped, err := mq.NewEvent(mq.EventSpec{
		ID: event.ID, Type: mq.EventAuditLogged, TenantID: event.TenantID,
		Payload: payload, OccurredAt: event.OccurredAt, Durable: true,
	})
	if err != nil {
		return err
	}
	if err := a.queue.Publish(ctx, "audit", wrapped); err != nil {
		// 投递失败缓冲，由后台 Flush 重试
		a.mu.Lock()
		a.buf = append(a.buf, event)
		a.mu.Unlock()
		return err
	}
	return nil
}

// Flush 重试缓冲中的事件。
func (a *Auditor) Flush(ctx context.Context) int {
	if a.queue == nil {
		return 0
	}
	a.mu.Lock()
	pending := a.buf
	a.buf = nil
	a.mu.Unlock()

	sent := 0
	remaining := make([]AuditEvent, 0)
	for _, event := range pending {
		payload, err := json.Marshal(event)
		if err != nil {
			remaining = append(remaining, event)
			continue
		}
		wrapped, err := mq.NewEvent(mq.EventSpec{
			ID: event.ID, Type: mq.EventAuditLogged, TenantID: event.TenantID,
			Payload: payload, OccurredAt: event.OccurredAt, Durable: true,
		})
		if err != nil {
			remaining = append(remaining, event)
			continue
		}
		if err := a.queue.Publish(ctx, "audit", wrapped); err != nil {
			remaining = append(remaining, event)
		} else {
			sent++
		}
	}
	a.mu.Lock()
	a.buf = append(remaining, a.buf...)
	a.mu.Unlock()
	return sent
}

func (a *Auditor) Pending() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.buf)
}

// NoopQueue 测试用队列，记录投递事件。
type NoopQueue struct {
	mu     sync.Mutex
	Events []mq.Event
	fail   bool
}

func (q *NoopQueue) Publish(ctx context.Context, topic string, event mq.Event) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.fail {
		return fmt.Errorf("queue unavailable")
	}
	q.Events = append(q.Events, event)
	return nil
}
func (q *NoopQueue) Subscribe(ctx context.Context, topic, group string, handler mq.Handler) error {
	return nil
}
func (q *NoopQueue) Close() error   { return nil }
func (q *NoopQueue) SetFail(f bool) { q.mu.Lock(); q.fail = f; q.mu.Unlock() }
func (q *NoopQueue) Count() int     { q.mu.Lock(); defer q.mu.Unlock(); return len(q.Events) }

var _ mq.Queue = (*NoopQueue)(nil)

// Package mq 定义消息队列抽象与领域事件。
// 具体适配器（RabbitMQ / Kafka / Redis Stream）在后续模块实现。
package mq

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Event 是跨服务同步的统一信封。生产者只能通过 NewEvent 构造；
// 适配器（memory / rabbitmq / kafka）只投递，不决定身份与时间。
type Event struct {
	ID         string          `json:"id"`
	Type       string          `json:"type"`
	TenantID   string          `json:"tenant_id"`
	Version    int64           `json:"version"`
	Payload    json.RawMessage `json:"payload"`
	OccurredAt time.Time       `json:"occurred_at"`
}

var (
	// ErrEventFields 表示信封缺少路由身份字段。
	ErrEventFields = errors.New("mq: event type and tenant are required")
	// ErrEventIDRequired 表示持久生产者没有提供显式事件 ID。
	ErrEventIDRequired = errors.New("mq: durable producers must supply an event ID")
	// ErrEventPayload 表示载荷不是合法 JSON。
	ErrEventPayload = errors.New("mq: event payload must be valid JSON")
)

// EventSpec 是生产者交给 NewEvent 的唯一输入。Durable 为真时 ID 必填：
// outbox / uow / notify 的身份绑定已提交事实，不能由适配器或进程计数器补发。
type EventSpec struct {
	ID         string
	Type       string
	TenantID   string
	Version    int64
	Payload    json.RawMessage
	OccurredAt time.Time
	Durable    bool
}

// NewEvent 是信封的唯一构造入口：它校验必填字段、统一把时间规范化到 UTC，
// 并实现唯一一条稳定 ID 规则——生产者显式提供 ID 时原样保留；否则由信封
// 内容确定性地派生，绝不使用会在重启后回收的进程内计数器。
//
// ADR-0011 允许至少一次交付：直发事件同样携带稳定 ID，消费者据此去重；
// 重投同一个事实必须复用同一信封，而不是重新构造一个不同 ID 的事件。
func NewEvent(spec EventSpec) (Event, error) {
	if spec.Type == "" || spec.TenantID == "" {
		return Event{}, ErrEventFields
	}
	if len(spec.Payload) != 0 && !json.Valid(spec.Payload) {
		return Event{}, ErrEventPayload
	}
	if spec.Durable && spec.ID == "" {
		return Event{}, ErrEventIDRequired
	}
	occurredAt := spec.OccurredAt.UTC()
	if occurredAt.IsZero() {
		occurredAt = time.Now().UTC()
	}
	id := spec.ID
	if id == "" {
		canonical, err := json.Marshal(struct {
			Type       string          `json:"type"`
			TenantID   string          `json:"tenant_id"`
			Version    int64           `json:"version"`
			Payload    json.RawMessage `json:"payload"`
			OccurredAt time.Time       `json:"occurred_at"`
		}{spec.Type, spec.TenantID, spec.Version, spec.Payload, occurredAt})
		if err != nil {
			return Event{}, err
		}
		sum := sha256.Sum256(canonical)
		id = "evt_" + hex.EncodeToString(sum[:16])
	}
	return Event{
		ID: id, Type: spec.Type, TenantID: spec.TenantID, Version: spec.Version,
		Payload: spec.Payload, OccurredAt: occurredAt,
	}, nil
}

// NewID 给持久生产者分配一个重启后不可回收的事件 ID。
func NewID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("mq: event ID: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// 事件类型：策略/配置变更走 MQ 广播，各实例收到后增量更新或重载 L1 缓存。
const (
	EventPolicyChanged   = "policy.changed"    // 角色/权限/组织/用户变更
	EventBrandingChanged = "branding.changed"  // 品牌配置发布
	EventJWKSRotated     = "jwks.rotated"      // 签名密钥轮换
	EventUserChanged     = "user.changed"      // 用户停用/删除/改绑
	EventAuditLogged     = "audit.logged"      // 审计事件
	EventNotification    = "notification.send" // 短信/邮件发送
	EventWebhook         = "webhook.deliver"   // Webhook 投递
)

// PolicyChangedPayload 策略变更载荷。
type PolicyChangedPayload struct {
	TenantID string   `json:"tenant_id"`
	Version  int64    `json:"version"`
	Affected []string `json:"affected"` // userID / roleID / orgID
	Reload   bool     `json:"reload"`   // true 表示要求全量重载该租户策略
}

// BrandingChangedPayload 品牌发布载荷。
type BrandingChangedPayload struct {
	TenantID string `json:"tenant_id"`
	Version  int    `json:"version"`
}

type Handler func(ctx context.Context, event Event) error

// Queue 由 rabbitmq / kafka / redis-stream 适配器实现。
type Queue interface {
	Publish(ctx context.Context, topic string, event Event) error
	Subscribe(ctx context.Context, topic, group string, handler Handler) error
	Close() error
}

// Drainer 由内部启动消费者 goroutine 的适配器实现。调用方取消订阅 context
// 后调用 Wait，会阻塞到所有消费者 goroutine 返回，从而保证正在执行的
// handler 在导出状态或关闭数据库之前完成。
type Drainer interface {
	Wait()
}

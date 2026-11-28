// Package mq 定义消息队列抽象与领域事件。
// 具体适配器（RabbitMQ / Kafka / Redis Stream）在后续模块实现。
package mq

import (
	"context"
	"encoding/json"
	"time"
)

// Event 是跨服务同步的统一信封。
type Event struct {
	ID         string          `json:"id"`
	Type       string          `json:"type"`
	TenantID   string          `json:"tenant_id"`
	Version    int64           `json:"version"`
	Payload    json.RawMessage `json:"payload"`
	OccurredAt time.Time       `json:"occurred_at"`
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

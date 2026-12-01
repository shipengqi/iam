// Package consumer 实现 worker 侧的 MQ 事件消费：审计落库、通知发送与 Webhook 投递。
package consumer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// AuditSink 审计事件持久化接口。
type AuditSink interface {
	SaveAudit(ctx context.Context, event notify.AuditEvent) error
}

// AuditHash 计算审计哈希链节点：前序哈希 + 事件关键字段 + 详情 JSON。
// 同一事件（ID/OccurredAt 不变）重复消费会得到相同哈希，用于幂等去重。
func AuditHash(prev string, event notify.AuditEvent) string {
	details, _ := json.Marshal(event.Details)
	payload := strings.Join([]string{
		prev, event.ID, event.TenantID, event.ActorID, event.Action,
		event.Resource, event.Outcome, event.OccurredAt.UTC().Format("2006-01-02T15:04:05.000000000Z"),
		string(details),
	}, "|")
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

// GormAuditSink 把审计事件写入 audit_logs，按租户上下文强制隔离。
type GormAuditSink struct {
	store *db.Store
}

func NewGormAuditSink(store *db.Store) *GormAuditSink {
	return &GormAuditSink{store: store}
}

// SaveAudit 落库。重复投递（相同哈希）直接跳过，保证至少一次投递下的幂等。
func (s *GormAuditSink) SaveAudit(ctx context.Context, event notify.AuditEvent) error {
	if event.TenantID == "" || event.Action == "" {
		return fmt.Errorf("consumer: audit tenant/action required")
	}
	ctx = domain.WithTenant(ctx, event.TenantID)
	scoped, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return err
	}

	// 哈希链：取该租户最后一条的哈希作为前序节点。
	var previous []string
	if err := scoped.Model(&domain.AuditLog{}).Order("id DESC").Limit(1).Pluck("hash", &previous).Error; err != nil {
		return err
	}
	prev := ""
	if len(previous) > 0 {
		prev = previous[0]
	}
	hash := AuditHash(prev, event)

	// 事件 ID 是幂等键（at-least-once 投递下重复消费只落库一次）。
	eventID := event.ID
	if eventID == "" {
		eventID = AuditHash("", event)
	}
	var existing int64
	if err := scoped.Model(&domain.AuditLog{}).Where("event_id = ?", eventID).Count(&existing).Error; err != nil {
		return err
	}
	if existing > 0 {
		return nil
	}

	// Outcome and occurrence time are part of the audit fact; audit_logs has no
	// dedicated outcome column, so keep them in the canonical metadata payload.
	details := make(map[string]any, len(event.Details)+2)
	for k, v := range event.Details {
		details[k] = v
	}
	details["outcome"] = event.Outcome
	details["occurred_at"] = event.OccurredAt.UTC().Format(time.RFC3339Nano)
	metadata, err := json.Marshal(details)
	if err != nil {
		return err
	}
	actorType := "user"
	if event.ActorID == "" {
		actorType = "system"
	}
	row := domain.AuditLog{
		TenantID: event.TenantID, EventID: eventID, ActorID: event.ActorID, ActorType: actorType,
		Action: event.Action, Target: event.Resource, IP: event.IP,
		UserAgent: event.UserAgent, Metadata: string(metadata), Hash: hash,
		CreatedAt: event.OccurredAt,
	}
	return scoped.Create(&row).Error
}

var _ AuditSink = (*GormAuditSink)(nil)

// Package consumer 实现 worker 侧的 MQ 事件消费：审计落库、通知发送与 Webhook 投递。
package consumer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"gorm.io/gorm"
)

// AuditSink 审计事件持久化接口。
type AuditSink interface {
	SaveAudit(ctx context.Context, event notify.AuditEvent, envelope mq.Event) error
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

// SaveAudit 在同一个主库事务内锁定租户链头、分配单调序号、写审计行、更新链头
// 并写消费收据。相同 event_id + 相同内容直接确认；相同 ID 不同内容不会覆盖
// 已落事实，而是隔离为 conflict 后返回 ErrReceiptConflict。
func (s *GormAuditSink) SaveAudit(ctx context.Context, event notify.AuditEvent, envelope mq.Event) error {
	if event.TenantID == "" || event.Action == "" {
		return fmt.Errorf("consumer: audit tenant/action required")
	}
	if event.OccurredAt.IsZero() {
		event.OccurredAt = time.Now().UTC()
	}
	// Canonicalise absent details before hashing so a replay can reconstruct
	// the same node from the metadata projection. Legacy rows with nil details
	// are accepted by the verifier's compatibility path.
	if event.Details == nil {
		event.Details = map[string]any{}
	}
	eventID := event.ID
	if eventID == "" {
		eventID = envelope.ID
	}
	if eventID == "" {
		// Legacy callers may omit the envelope ID; derive a stable one before
		// hashing so retries carry the same audit id.
		eventID = AuditHash("", event)
	}
	event.ID = eventID
	fingerprint, err := EventFingerprint(envelope)
	if err != nil {
		return err
	}

	var conflict bool
	err = withSystemDB(ctx, s.store, "audit chain lock, row, head and receipt", func(q *gorm.DB) error {
		if err := lockTenant(q, event.TenantID); err != nil {
			return err
		}
		head, err := ensureChainHead(q, event.TenantID)
		if err != nil {
			return err
		}
		var receipt ConsumerReceipt
		err = q.First(&receipt, "event_id = ?", eventID).Error
		if err == nil {
			if receipt.Status == ReceiptConflict || receipt.PayloadHash != fingerprint {
				if err := storeConflict(q, receipt, "same event ID with different content"); err != nil {
					return err
				}
				conflict = true
				return nil
			}
			return nil // already committed with the same content
		}
		if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}

		sequence := head.Sequence + 1
		hash := AuditHash(head.HeadHash, event)

		// Outcome and occurrence time are part of the audit fact; audit_logs has
		// no dedicated outcome column, so keep them in canonical metadata.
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
		now := time.Now().UTC()
		row := domain.AuditLog{
			TenantID: event.TenantID, Sequence: sequence, EventID: eventID,
			ActorID: event.ActorID, ActorType: actorType,
			Action: event.Action, Target: event.Resource, IP: event.IP,
			UserAgent: event.UserAgent, Metadata: string(metadata), Hash: hash,
			CreatedAt: event.OccurredAt,
		}
		if err := q.Create(&row).Error; err != nil {
			return err
		}
		if err := q.Model(&AuditChainHead{}).Where("tenant_id = ?", event.TenantID).Updates(map[string]any{
			"sequence": sequence, "head_hash": hash, "updated_at": now,
		}).Error; err != nil {
			return err
		}
		return q.Create(&ConsumerReceipt{
			EventID: eventID, TenantID: event.TenantID, Topic: "audit",
			EventType: envelope.Type, PayloadHash: fingerprint,
			Status: ReceiptAudited, CreatedAt: now, CompletedAt: &now,
		}).Error
	})
	if err != nil {
		return err
	}
	if conflict {
		return ErrReceiptConflict
	}
	return nil
}

var _ AuditSink = (*GormAuditSink)(nil)

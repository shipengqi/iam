// Package consumer 实现 worker 侧的 MQ 事件消费：审计落库、通知发送与 Webhook 投递。
package consumer

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"gorm.io/gorm"
)

// AuditSink 审计事件持久化接口。
type AuditSink interface {
	SaveAudit(ctx context.Context, event notify.AuditEvent, envelope mq.Event) error
}

// GormAuditSink 把审计事件写入 audit_logs，按租户上下文强制隔离。
// 编码规则由 AuditCodec 持有，sink 只负责事务内的链锁与持久化。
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
	codec := AuditCodec{}
	eventID := event.ID
	if eventID == "" {
		eventID = envelope.ID
	}
	if eventID == "" {
		// Legacy callers may omit the envelope ID; derive a stable one before
		// hashing so retries carry the same audit id.
		eventID = codec.Hash("", event)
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
		hash := codec.Hash(head.HeadHash, event)
		row, err := codec.Encode(event)
		if err != nil {
			return err
		}
		row.Sequence = sequence
		row.Hash = hash
		now := time.Now().UTC()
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

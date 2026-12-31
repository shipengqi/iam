// Package consumer 实现 worker 侧的 MQ 事件消费：审计落库、通知发送与 Webhook 投递。
package consumer

import (
	"context"
	"fmt"
	"time"

	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/auditchain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/deliveryledger"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// AuditSink 审计事件持久化接口。
type AuditSink interface {
	SaveAudit(ctx context.Context, event notify.AuditEvent, envelope mq.Event) error
}

// GormAuditSink 把审计事件写入 audit_logs，按租户上下文强制隔离。
// 编码规则由 auditchain.Codec 持有，sink 只负责事务内的链锁与持久化。
type GormAuditSink struct {
	store *db.Store
}

func NewGormAuditSink(store *db.Store) *GormAuditSink {
	return &GormAuditSink{store: store}
}

// SaveAudit 在同一个主库事务内锁定租户链头、分配单调序号、写审计行、更新链头
// 并写消费收据。相同 event_id + 相同内容直接确认；相同 ID 不同内容不会覆盖
// 已落事实，而是隔离为 conflict 后返回 deliveryledger.ErrReceiptConflict。
func (s *GormAuditSink) SaveAudit(ctx context.Context, event notify.AuditEvent, envelope mq.Event) error {
	if event.TenantID == "" || event.Action == "" {
		return fmt.Errorf("consumer: audit tenant/action required")
	}
	if event.OccurredAt.IsZero() {
		event.OccurredAt = time.Now().UTC()
	}
	codec := auditchain.Codec{}

	var conflict bool
	err := s.store.WithinSystem(ctx, "audit chain lock, row, head and receipt", func(_ context.Context, q *gorm.DB) error {
		// 互斥由 ensureChainHead 对 chain-head 行的 FOR UPDATE 独占承担。
		// 不再锁 tenants 行：那会让同一租户的全部审计写入与管理面租户更新
		// 争同一把锁，把审计吞吐压到单行串行。
		head, err := ensureChainHead(q, event.TenantID)
		if err != nil {
			return err
		}
		// One claim module owns the ID fallback, three-state decision and
		// conflict receipt. This adapter keeps only its post-commit hook.
		claim, err := deliveryledger.ClaimEvent(ctx, deliveryledger.NewClaimStore(q), deliveryledger.Claim{
			Envelope: envelope, Topic: "audit", Status: deliveryledger.ReceiptAudited,
		})
		if err != nil {
			return err
		}
		if claim.State == deliveryledger.ClaimConflict {
			conflict = true
			return nil
		}
		event.ID = claim.EventID
		if claim.State == deliveryledger.ClaimDuplicate {
			return nil // already committed with the same content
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
		return q.Model(&auditchain.Head{}).Where("tenant_id = ?", event.TenantID).Updates(map[string]any{
			"sequence": sequence, "head_hash": hash, "updated_at": now,
		}).Error
	})
	if err != nil {
		return err
	}
	if conflict {
		return deliveryledger.ErrReceiptConflict
	}
	return nil
}

var _ AuditSink = (*GormAuditSink)(nil)

// ErrCheckpointSignerMissing is owned by platform/auditchain.
var ErrCheckpointSignerMissing = auditchain.ErrCheckpointSignerMissing

func ensureChainHead(q *gorm.DB, tenantID string) (auditchain.Head, error) {
	var head auditchain.Head
	now := time.Now().UTC()
	if err := q.Clauses(clause.OnConflict{DoNothing: true}).Create(&auditchain.Head{
		TenantID: tenantID, Sequence: 0, HeadHash: "", UpdatedAt: now,
	}).Error; err != nil {
		return head, err
	}
	if err := q.Clauses(clause.Locking{Strength: "UPDATE"}).First(&head, "tenant_id = ?", tenantID).Error; err != nil {
		return head, err
	}
	return head, nil
}

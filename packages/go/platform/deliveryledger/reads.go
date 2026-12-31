package deliveryledger

import (
	"context"

	"github.com/iam-platform/iam/packages/go/platform/db"
)

// WebhookRecords reads only the caller's tenant, including historical URL
// versions of the subscription. The operator-visible target is the hook ID.
func (s *DeliveryStore) WebhookRecords(ctx context.Context, hookID string, limit int) ([]DeliveryRecord, error) {
	q, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var rows []DeliveryRecord
	if err := q.Model(&DeliveryRecord{}).Where("kind = ? AND target = ?", "webhook", hookID).
		Order("created_at DESC").Limit(limit).Find(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}

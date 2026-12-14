package consumer

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/retrypolicy"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const defaultDeliveryMaxAttempts = 3

// DeliveryStore owns per-target delivery state. A receipt is claimed once per
// event; each external target then succeeds, fails or reports an unknown
// result independently. Success is never retried because another target fails.
type DeliveryStore struct {
	store     *db.Store
	RetryBase time.Duration
	RetryMax  time.Duration
	// MaxAttempts caps retryable attempts per target. Reaching the cap turns
	// the record terminal (abandoned) instead of retrying forever.
	MaxAttempts int
}

func NewDeliveryStore(store *db.Store) *DeliveryStore {
	return &DeliveryStore{
		store: store, RetryBase: time.Second, RetryMax: 10 * time.Minute,
		MaxAttempts: defaultDeliveryMaxAttempts,
	}
}

func (s *DeliveryStore) maxAttempts() int {
	if s == nil || s.MaxAttempts <= 0 {
		return defaultDeliveryMaxAttempts
	}
	return s.MaxAttempts
}

var _ DeliverySink = (*DeliveryStore)(nil)

// Plan records the event receipt and any new targets in one transaction, then
// returns the targets currently due. Existing succeeded rows are excluded.
func (s *DeliveryStore) Plan(ctx context.Context, event mq.Event, targets []DeliveryTarget) ([]DeliveryRecord, error) {
	var due []DeliveryRecord
	if s == nil || s.store == nil {
		return nil, errors.New("consumer: delivery store is not configured")
	}
	if event.TenantID == "" || event.Type == "" {
		return nil, errors.New("consumer: delivery event tenant/type required")
	}
	var conflict bool
	err := withSystemDB(ctx, s.store, "delivery receipt and independent targets", func(q *gorm.DB) error {
		if err := lockTenant(q, event.TenantID); err != nil {
			return err
		}
		// The same claim module as the audit consumer decides replay vs
		// conflict and writes the conflict receipt; delivery keeps only its
		// independent-target hook below.
		claim, err := ClaimEvent(ctx, gormClaimStore{q}, Claim{
			Envelope: event, Topic: event.Type, Status: ReceiptDelivering,
		})
		if err != nil {
			return err
		}
		if claim.State == ClaimConflict {
			conflict = true
			return nil
		}
		event.ID = claim.EventID
		now := time.Now().UTC()

		for _, target := range targets {
			if target.Kind == "" || target.TargetKey == "" {
				return errors.New("consumer: delivery target kind/key required")
			}
			row := DeliveryRecord{
				ID:       deliveryRecordID(event.TenantID, event.ID, target),
				TenantID: event.TenantID, EventID: event.ID,
				Kind: target.Kind, TargetKey: target.TargetKey, Target: target.Target,
				Status: DeliveryPending, NextAttemptAt: now,
				CreatedAt: now, UpdatedAt: now,
			}
			if err := q.Clauses(clause.OnConflict{DoNothing: true}).Create(&row).Error; err != nil {
				return err
			}
		}
		// A pending/failed target that is no longer part of the current plan
		// (disabled, deleted, unreadable or URL-changed subscription) is
		// terminal. Settling it here keeps sibling targets moving and avoids a
		// permanently pending orphan.
		orphan := q.Model(&DeliveryRecord{}).
			Where("tenant_id = ? AND event_id = ? AND status IN ?", event.TenantID, event.ID, retryableDeliveryStatuses)
		if len(targets) > 0 {
			keys := make([]string, 0, len(targets))
			for _, target := range targets {
				keys = append(keys, target.TargetKey)
			}
			orphan = orphan.Where("target_key NOT IN ?", keys)
		}
		if err := orphan.Updates(map[string]any{
			"status": DeliveryCancelled, "last_error": "consumer: delivery target no longer active",
			"next_attempt_at": now, "updated_at": now,
		}).Error; err != nil {
			return err
		}
		// Rows written before the attempt cap (or by a crashed prior attempt)
		// must not be retried once their budget is exhausted.
		if err := q.Model(&DeliveryRecord{}).
			Where("tenant_id = ? AND event_id = ? AND status IN ? AND attempts >= ?",
				event.TenantID, event.ID, retryableDeliveryStatuses, s.maxAttempts()).
			Updates(map[string]any{
				"status": DeliveryAbandoned, "last_error": "consumer: delivery attempts exhausted",
				"next_attempt_at": now, "updated_at": now,
			}).Error; err != nil {
			return err
		}
		return q.Where("tenant_id = ? AND event_id = ? AND status IN ? AND next_attempt_at <= ?",
			event.TenantID, event.ID, retryableDeliveryStatuses, now).
			Order("id").Find(&due).Error
	})
	if err != nil {
		return nil, err
	}
	if conflict {
		return nil, ErrReceiptConflict
	}
	return due, nil
}

// finalDeliveryStatus upgrades a retryable result to abandoned when the
// attempt budget is exhausted.
func finalDeliveryStatus(status string, attempts, maxAttempts int) string {
	if status != DeliveryFailed && status != DeliveryUnknown {
		return status
	}
	if maxAttempts <= 0 {
		maxAttempts = defaultDeliveryMaxAttempts
	}
	if attempts+1 >= maxAttempts {
		return DeliveryAbandoned
	}
	return status
}

// Mark stores the final result of one independent delivery attempt. Unknown
// is an explicit state for external systems that cannot confirm delivery;
// it is retried and may produce a duplicate at the receiver.
func (s *DeliveryStore) Mark(ctx context.Context, record DeliveryRecord, status string, deliveryErr error) error {
	switch status {
	case DeliverySucceeded, DeliveryFailed, DeliveryUnknown, DeliveryCancelled, DeliveryAbandoned:
	default:
		return fmt.Errorf("consumer: unsupported delivery status %q", status)
	}
	now := time.Now().UTC()
	return withSystemDB(ctx, s.store, "independent delivery result", func(q *gorm.DB) error {
		var current DeliveryRecord
		if err := q.First(&current, "id = ?", record.ID).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return fmt.Errorf("consumer: delivery record %s vanished", record.ID)
			}
			return err
		}
		status = finalDeliveryStatus(status, current.Attempts, s.maxAttempts())
		next := now
		if status == DeliveryFailed || status == DeliveryUnknown {
			next = now.Add(s.retryDelay(current.Attempts + 1))
		}
		updates := map[string]any{
			"status": status, "next_attempt_at": next,
			"last_error": strPtr(deliveryErrorText(deliveryErr)), "updated_at": now,
		}
		if status != DeliveryCancelled {
			updates["attempts"] = gorm.Expr("attempts + 1")
		}
		result := q.Model(&DeliveryRecord{}).Where("id = ?", record.ID).Updates(updates)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			return fmt.Errorf("consumer: delivery record %s vanished", record.ID)
		}
		return nil
	})
}

func (s *DeliveryStore) retryDelay(attempt int) time.Duration {
	return retrypolicy.Policy{Base: s.RetryBase, Max: s.RetryMax}.Delay(attempt)
}

// Pending counts unfinished targets. A redelivery before their next attempt
// must stay unacknowledged instead of silently completing the event.
func (s *DeliveryStore) Pending(ctx context.Context, tenantID, eventID string) (int64, error) {
	var count int64
	err := withSystemDB(ctx, s.store, "pending delivery inspection", func(q *gorm.DB) error {
		return q.Model(&DeliveryRecord{}).
			Where("tenant_id = ? AND event_id = ? AND status IN ?", tenantID, eventID, retryableDeliveryStatuses).
			Count(&count).Error
	})
	return count, err
}

// Records exposes delivery state to operators and verification cases.
func (s *DeliveryStore) Records(ctx context.Context, tenantID, eventID string) ([]DeliveryRecord, error) {
	var rows []DeliveryRecord
	err := withSystemDB(ctx, s.store, "delivery record inspection", func(q *gorm.DB) error {
		return q.Where("tenant_id = ? AND event_id = ?", tenantID, eventID).Order("id").Find(&rows).Error
	})
	return rows, err
}

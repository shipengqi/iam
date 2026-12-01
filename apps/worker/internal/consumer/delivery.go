package consumer

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// DeliveryStore owns per-target delivery state. A receipt is claimed once per
// event; each external target then succeeds, fails or reports an unknown
// result independently. Success is never retried because another target fails.
type DeliveryStore struct {
	store     *db.Store
	RetryBase time.Duration
	RetryMax  time.Duration
}

func NewDeliveryStore(store *db.Store) *DeliveryStore {
	return &DeliveryStore{store: store, RetryBase: time.Second, RetryMax: 10 * time.Minute}
}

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
	fingerprint, err := EventFingerprint(event)
	if err != nil {
		return nil, err
	}
	eventID := event.ID
	if eventID == "" {
		eventID = "evt_" + fingerprint
		event.ID = eventID
		fingerprint, err = EventFingerprint(event)
		if err != nil {
			return nil, err
		}
	}

	var conflict bool
	err = withSystemDB(ctx, s.store, "delivery receipt and independent targets", func(q *gorm.DB) error {
		if err := lockTenant(q, event.TenantID); err != nil {
			return err
		}
		now := time.Now().UTC()
		var receipt ConsumerReceipt
		err := q.First(&receipt, "event_id = ?", eventID).Error
		switch {
		case err == nil:
			if receipt.Status == ReceiptConflict || receipt.PayloadHash != fingerprint {
				if err := storeConflict(q, receipt, "same event ID with different content"); err != nil {
					return err
				}
				conflict = true
				return nil
			}
		case errors.Is(err, gorm.ErrRecordNotFound):
			receipt = ConsumerReceipt{
				EventID: eventID, TenantID: event.TenantID, Topic: event.Type,
				EventType: event.Type, PayloadHash: fingerprint,
				Status: ReceiptDelivering, CreatedAt: now,
			}
			if err := q.Create(&receipt).Error; err != nil {
				return err
			}
		default:
			return err
		}

		for _, target := range targets {
			if target.Kind == "" || target.TargetKey == "" {
				return errors.New("consumer: delivery target kind/key required")
			}
			row := DeliveryRecord{
				ID:       deliveryRecordID(event.TenantID, eventID, target),
				TenantID: event.TenantID, EventID: eventID,
				Kind: target.Kind, TargetKey: target.TargetKey, Target: target.Target,
				Status: DeliveryPending, NextAttemptAt: now,
				CreatedAt: now, UpdatedAt: now,
			}
			if err := q.Clauses(clause.OnConflict{DoNothing: true}).Create(&row).Error; err != nil {
				return err
			}
		}
		return q.Where("event_id = ? AND status <> ? AND next_attempt_at <= ?", eventID, DeliverySucceeded, now).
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

// Mark stores the final result of one independent delivery attempt. Unknown
// is an explicit state for external systems that cannot confirm delivery;
// it is retried and may produce a duplicate at the receiver.
func (s *DeliveryStore) Mark(ctx context.Context, record DeliveryRecord, status string, deliveryErr error) error {
	if status != DeliverySucceeded && status != DeliveryFailed && status != DeliveryUnknown {
		return fmt.Errorf("consumer: unsupported delivery status %q", status)
	}
	now := time.Now().UTC()
	next := now
	if status != DeliverySucceeded {
		next = now.Add(s.retryDelay(record.Attempts + 1))
	}
	return withSystemDB(ctx, s.store, "independent delivery result", func(q *gorm.DB) error {
		result := q.Model(&DeliveryRecord{}).Where("id = ?", record.ID).Updates(map[string]any{
			"status": status, "attempts": gorm.Expr("attempts + 1"),
			"next_attempt_at": next, "last_error": strPtr(deliveryErrorText(deliveryErr)),
			"updated_at": now,
		})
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
	base := s.RetryBase
	if base <= 0 {
		base = time.Second
	}
	max := s.RetryMax
	if max <= 0 {
		max = 10 * time.Minute
	}
	delay := base
	for i := 1; i < attempt && delay < max; i++ {
		delay *= 2
	}
	if delay > max {
		return max
	}
	return delay
}

// Pending counts unfinished targets. A redelivery before their next attempt
// must stay unacknowledged instead of silently completing the event.
func (s *DeliveryStore) Pending(ctx context.Context, tenantID, eventID string) (int64, error) {
	var count int64
	err := withSystemDB(ctx, s.store, "pending delivery inspection", func(q *gorm.DB) error {
		return q.Model(&DeliveryRecord{}).
			Where("tenant_id = ? AND event_id = ? AND status <> ?", tenantID, eventID, DeliverySucceeded).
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

package consumer

import (
	"context"
	"errors"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/mq"
	"gorm.io/gorm"
)

// ErrReceiptConflict is the single conflict signal every consumer returns to
// the dispatcher: the same event ID arrived with different content and was
// isolated in a conflict receipt instead of being retried forever.
var ErrReceiptConflict = errors.New("consumer: event ID reused with different content")

// ClaimState is the one three-state receipt vocabulary shared by consumers.
type ClaimState string

const (
	ClaimNew       ClaimState = "new"
	ClaimDuplicate ClaimState = "duplicate"
	ClaimConflict  ClaimState = "conflict"
)

// Claim is the producer-independent input to the receipt claim module.
// Status is declared by the calling adapter: audit commits its chain row in
// the claim transaction (ReceiptAudited), delivery keeps independent targets
// (ReceiptDelivering). The module owns the idempotency decision only.
type Claim struct {
	Envelope mq.Event
	Topic    string
	Status   string
}

// ClaimResult is the decision plus the resolved event ID used by the
// adapter's own side effects.
type ClaimResult struct {
	State   ClaimState
	EventID string
}

// ClaimStore is the small persistence seam behind the claim module. The
// production adapter runs all three operations in the caller's transaction;
// a fake can exercise the decision without a database.
type ClaimStore interface {
	FindReceipt(ctx context.Context, eventID string) (ConsumerReceipt, error)
	CreateReceipt(ctx context.Context, receipt ConsumerReceipt) error
	MarkConflict(ctx context.Context, eventID, reason string) error
}

// ClaimID is the single deterministic ID fallback for every consumer. An
// explicit envelope ID always wins; an absent ID is derived from the envelope
// content, so a redelivery carries the same identity without a counter.
func ClaimID(event mq.Event) (string, error) {
	if event.ID != "" {
		return event.ID, nil
	}
	return EventFingerprint(event)
}

// ClaimEvent resolves identity, decides New/Duplicate/Conflict and writes the
// conflict receipt. It does not perform any adapter side effect: callers run
// their audit row or delivery targets only after a New decision, inside the
// same transaction.
func ClaimEvent(ctx context.Context, store ClaimStore, claim Claim) (ClaimResult, error) {
	fingerprint, err := EventFingerprint(claim.Envelope)
	if err != nil {
		return ClaimResult{}, err
	}
	eventID, err := ClaimID(claim.Envelope)
	if err != nil {
		return ClaimResult{}, err
	}
	receipt, err := store.FindReceipt(ctx, eventID)
	switch {
	case err == nil:
		if receipt.Status == ReceiptConflict || receipt.PayloadHash != fingerprint {
			if err := store.MarkConflict(ctx, eventID, "same event ID with different content"); err != nil {
				return ClaimResult{}, err
			}
			return ClaimResult{State: ClaimConflict, EventID: eventID}, nil
		}
		return ClaimResult{State: ClaimDuplicate, EventID: eventID}, nil
	case errors.Is(err, gorm.ErrRecordNotFound):
		now := time.Now().UTC()
		entry := ConsumerReceipt{
			EventID: eventID, TenantID: claim.Envelope.TenantID, Topic: claim.Topic,
			EventType: claim.Envelope.Type, PayloadHash: fingerprint,
			Status: claim.Status, CreatedAt: now,
		}
		if claim.Status == ReceiptAudited {
			completed := now
			entry.CompletedAt = &completed
		}
		if err := store.CreateReceipt(ctx, entry); err != nil {
			return ClaimResult{}, err
		}
		return ClaimResult{State: ClaimNew, EventID: eventID}, nil
	default:
		return ClaimResult{}, err
	}
}

// gormClaimStore adapts the caller's transaction handle to ClaimStore.
type gormClaimStore struct{ q *gorm.DB }

func (s gormClaimStore) FindReceipt(ctx context.Context, eventID string) (ConsumerReceipt, error) {
	var receipt ConsumerReceipt
	err := s.q.WithContext(ctx).First(&receipt, "event_id = ?", eventID).Error
	return receipt, err
}

func (s gormClaimStore) CreateReceipt(ctx context.Context, receipt ConsumerReceipt) error {
	return s.q.WithContext(ctx).Create(&receipt).Error
}

func (s gormClaimStore) MarkConflict(ctx context.Context, eventID, reason string) error {
	return s.q.WithContext(ctx).Model(&ConsumerReceipt{}).
		Where("event_id = ? AND status <> ?", eventID, ReceiptConflict).
		Updates(map[string]any{
			"status": ReceiptConflict, "last_error": reason, "completed_at": time.Now().UTC(),
		}).Error
}

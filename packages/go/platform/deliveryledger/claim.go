package deliveryledger

import (
	"context"
	"errors"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/mq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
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

// ReceiptLocker is an optional ClaimStore capability used when concurrent
// claims for the same event must serialize without a tenant-wide lock: it
// inserts the receipt if absent, then locks and returns the authoritative row.
// created reports whether this call inserted it.
type ReceiptLocker interface {
	LockReceipt(ctx context.Context, entry ConsumerReceipt) (receipt ConsumerReceipt, created bool, err error)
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
		return resolveExistingReceipt(ctx, store, receipt, fingerprint, eventID)
	case errors.Is(err, gorm.ErrRecordNotFound):
		entry := newReceipt(eventID, fingerprint, claim)
		if err := store.CreateReceipt(ctx, entry); err != nil {
			return ClaimResult{}, err
		}
		return ClaimResult{State: ClaimNew, EventID: eventID}, nil
	default:
		return ClaimResult{}, err
	}
}

// ClaimEventLocked is ClaimEvent for adapters that serialize same-event plan
// mutations by locking the receipt row (event-scoped) instead of the tenant
// row. The insert-if-absent and row lock happen atomically in the store, so
// concurrent first deliveries of the same event cannot both claim New.
func ClaimEventLocked(ctx context.Context, store ClaimStore, claim Claim) (ClaimResult, error) {
	locker, ok := store.(ReceiptLocker)
	if !ok {
		return ClaimResult{}, errors.New("consumer: claim store does not support receipt locking")
	}
	fingerprint, err := EventFingerprint(claim.Envelope)
	if err != nil {
		return ClaimResult{}, err
	}
	eventID, err := ClaimID(claim.Envelope)
	if err != nil {
		return ClaimResult{}, err
	}
	receipt, created, err := locker.LockReceipt(ctx, newReceipt(eventID, fingerprint, claim))
	if err != nil {
		return ClaimResult{}, err
	}
	if created {
		return ClaimResult{State: ClaimNew, EventID: eventID}, nil
	}
	return resolveExistingReceipt(ctx, store, receipt, fingerprint, eventID)
}

func newReceipt(eventID, fingerprint string, claim Claim) ConsumerReceipt {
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
	return entry
}

func resolveExistingReceipt(ctx context.Context, store ClaimStore, receipt ConsumerReceipt, fingerprint, eventID string) (ClaimResult, error) {
	if receipt.Status == ReceiptConflict || receipt.PayloadHash != fingerprint {
		if err := store.MarkConflict(ctx, eventID, "same event ID with different content"); err != nil {
			return ClaimResult{}, err
		}
		return ClaimResult{State: ClaimConflict, EventID: eventID}, nil
	}
	return ClaimResult{State: ClaimDuplicate, EventID: eventID}, nil
}

// gormClaimStore adapts the caller's transaction handle to ClaimStore.
type gormClaimStore struct{ q *gorm.DB }

// NewClaimStore adapts an existing transaction to the receipt seam. Audit
// callers commit their fact and receipt together in that transaction.
func NewClaimStore(q *gorm.DB) ClaimStore { return gormClaimStore{q: q} }

func (s gormClaimStore) FindReceipt(ctx context.Context, eventID string) (ConsumerReceipt, error) {
	var receipt ConsumerReceipt
	err := s.q.WithContext(ctx).First(&receipt, "event_id = ?", eventID).Error
	return receipt, err
}

func (s gormClaimStore) CreateReceipt(ctx context.Context, receipt ConsumerReceipt) error {
	return s.q.WithContext(ctx).Create(&receipt).Error
}

// LockReceipt inserts the receipt if absent and locks the row for the rest of
// the caller's transaction. The insert uses ON CONFLICT DO NOTHING so a
// concurrent first claim waits for the winner and then observes its row
// instead of failing with a duplicate-key error.
func (s gormClaimStore) LockReceipt(ctx context.Context, entry ConsumerReceipt) (ConsumerReceipt, bool, error) {
	res := s.q.WithContext(ctx).Clauses(clause.OnConflict{DoNothing: true}).Create(&entry)
	if res.Error != nil {
		return ConsumerReceipt{}, false, res.Error
	}
	created := res.RowsAffected > 0
	var receipt ConsumerReceipt
	if err := s.q.WithContext(ctx).Clauses(clause.Locking{Strength: "UPDATE"}).
		First(&receipt, "event_id = ?", entry.EventID).Error; err != nil {
		return ConsumerReceipt{}, false, err
	}
	return receipt, created, nil
}

func (s gormClaimStore) MarkConflict(ctx context.Context, eventID, reason string) error {
	return s.q.WithContext(ctx).Model(&ConsumerReceipt{}).
		Where("event_id = ? AND status <> ?", eventID, ReceiptConflict).
		Updates(map[string]any{
			"status": ReceiptConflict, "last_error": reason, "completed_at": time.Now().UTC(),
		}).Error
}

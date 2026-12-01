package consumer

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// F2 receipt and delivery states. A receipt records that the event was
// accepted by a consumer; delivery rows track each external target separately.
const (
	ReceiptAudited    = "audited"
	ReceiptDelivering = "delivering"
	ReceiptConflict   = "conflict"

	DeliveryPending   = "pending"
	DeliverySucceeded = "succeeded"
	DeliveryFailed    = "failed"
	// DeliveryUnknown means an external system may have accepted the request
	// but its result could not be confirmed (for example an SMTP timeout).
	DeliveryUnknown = "unknown"
)

// ErrReceiptConflict marks the same event ID delivered with different content.
// It is isolated in a receipt row and acknowledged, never retried forever.
var ErrReceiptConflict = errors.New("consumer: event ID reused with different content")

// ErrCheckpointSignerMissing means no out-of-band key was configured for a
// signed audit checkpoint.
var ErrCheckpointSignerMissing = errors.New("consumer: checkpoint signer is not configured")

// ConsumerReceipt is the durable, transaction-bound consumption record.
type ConsumerReceipt struct {
	EventID     string    `gorm:"primaryKey;size:64"`
	TenantID    string    `gorm:"size:64;index:idx_consumer_receipt_tenant"`
	Topic       string    `gorm:"size:64"`
	EventType   string    `gorm:"size:64"`
	PayloadHash string    `gorm:"size:64"`
	Status      string    `gorm:"size:20"`
	LastError   *string   `gorm:"type:text"`
	CreatedAt   time.Time `gorm:"index:idx_consumer_receipt_tenant,priority:2"`
	CompletedAt *time.Time
}

func (ConsumerReceipt) TableName() string { return "consumer_receipts" }

// DeliveryRecord carries the state of one event/target pair. Succeeded rows
// are never retried when a different target fails for the same event.
type DeliveryRecord struct {
	ID            string `gorm:"primaryKey;size:64"`
	TenantID      string `gorm:"size:64;uniqueIndex:idx_delivery_target,priority:1"`
	EventID       string `gorm:"size:64;uniqueIndex:idx_delivery_target,priority:2"`
	Kind          string `gorm:"size:24;uniqueIndex:idx_delivery_target,priority:3"`
	TargetKey     string `gorm:"size:64;uniqueIndex:idx_delivery_target,priority:4"`
	Target        string `gorm:"size:255"`
	Status        string `gorm:"size:20;index:idx_delivery_due,priority:1"`
	Attempts      int
	NextAttemptAt time.Time `gorm:"index:idx_delivery_due,priority:2"`
	LastError     *string   `gorm:"type:text"`
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

func (DeliveryRecord) TableName() string { return "delivery_records" }

// DeliveryTarget identifies an external side effect without assuming the
// external system is idempotent. Target is an operator-readable label;
// TargetKey is the stable, privacy-preserving idempotency part of the key.
type DeliveryTarget struct {
	Kind      string
	Target    string
	TargetKey string
}

func NewDeliveryTarget(kind, target string) DeliveryTarget {
	sum := sha256.Sum256([]byte(kind + "|" + target))
	return DeliveryTarget{Kind: kind, Target: target, TargetKey: hex.EncodeToString(sum[:])}
}

// EventFingerprint covers the stable envelope, including payload and time.
// The same ID with a different fingerprint is a conflict, not a retry.
func EventFingerprint(event mq.Event) (string, error) {
	body, err := json.Marshal(event)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:]), nil
}

func deliveryRecordID(tenantID, eventID string, target DeliveryTarget) string {
	sum := sha256.Sum256([]byte(tenantID + "|" + eventID + "|" + target.Kind + "|" + target.TargetKey))
	return hex.EncodeToString(sum[:])
}

func withSystemDB(ctx context.Context, store *db.Store, reason string, fn func(*gorm.DB) error) error {
	sysCtx := domain.WithSystemCall(ctx)
	return store.Within(sysCtx, nil, func(txctx context.Context) error {
		spec, err := db.System(reason)
		if err != nil {
			return err
		}
		q, err := store.Query(txctx, spec)
		if err != nil {
			return err
		}
		return fn(q)
	})
}

// lockTenant serializes all receipt/chain mutations for one tenant. The row
// lives in the primary database, so no MQ timing is involved.
func lockTenant(q *gorm.DB, tenantID string) error {
	var tenant domain.Tenant
	err := q.Clauses(clause.Locking{Strength: "UPDATE"}).First(&tenant, "id = ?", tenantID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		// Late events may arrive after a development tenant was removed. The
		// chain-head row locked by the caller is still the authoritative mutex.
		return nil
	}
	return err
}

func ensureChainHead(q *gorm.DB, tenantID string) (AuditChainHead, error) {
	var head AuditChainHead
	now := time.Now().UTC()
	if err := q.Clauses(clause.OnConflict{DoNothing: true}).Create(&AuditChainHead{
		TenantID: tenantID, Sequence: 0, HeadHash: "", UpdatedAt: now,
	}).Error; err != nil {
		return head, err
	}
	if err := q.Clauses(clause.Locking{Strength: "UPDATE"}).First(&head, "tenant_id = ?", tenantID).Error; err != nil {
		return head, err
	}
	return head, nil
}

func storeConflict(q *gorm.DB, receipt ConsumerReceipt, reason string) error {
	if receipt.Status == ReceiptConflict {
		return nil
	}
	return q.Model(&ConsumerReceipt{}).Where("event_id = ? AND status <> ?", receipt.EventID, ReceiptConflict).
		Updates(map[string]any{"status": ReceiptConflict, "last_error": reason, "completed_at": time.Now().UTC()}).Error
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func deliveryErrorText(err error) string {
	if err == nil {
		return ""
	}
	message := err.Error()
	if len(message) > 2000 {
		return message[:2000]
	}
	return message
}

func randomID(prefix string) (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("consumer: random ID: %w", err)
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

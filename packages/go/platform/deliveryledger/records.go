package deliveryledger

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"gorm.io/gorm"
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
	// DeliveryCancelled is terminal: the target (for example a disabled,
	// deleted or reconfigured webhook) no longer exists for this event.
	DeliveryCancelled = "cancelled"
	// DeliveryAbandoned is terminal: the retry budget is exhausted.
	DeliveryAbandoned = "abandoned"
)

// retryableDeliveryStatuses are the only statuses Plan may return and Mark may
// retry. Terminal statuses must neither block siblings nor keep an event
// unacknowledged forever.
var retryableDeliveryStatuses = []string{DeliveryPending, DeliveryFailed, DeliveryUnknown}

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
	ID            string    `json:"id" gorm:"primaryKey;size:64"`
	TenantID      string    `json:"tenant_id" gorm:"size:64;uniqueIndex:idx_delivery_target,priority:1"`
	EventID       string    `json:"event_id" gorm:"size:64;uniqueIndex:idx_delivery_target,priority:2"`
	Kind          string    `json:"kind" gorm:"size:24;uniqueIndex:idx_delivery_target,priority:3"`
	TargetKey     string    `json:"target_key" gorm:"size:64;uniqueIndex:idx_delivery_target,priority:4"`
	Target        string    `json:"target" gorm:"size:255"`
	Status        string    `json:"status" gorm:"size:20;index:idx_delivery_due,priority:1"`
	Attempts      int       `json:"attempts"`
	NextAttemptAt time.Time `json:"next_attempt_at" gorm:"index:idx_delivery_due,priority:2"`
	LastError     *string   `json:"last_error,omitempty" gorm:"type:text"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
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
	return store.WithinSystem(ctx, reason, func(_ context.Context, q *gorm.DB) error {
		return fn(q)
	})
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

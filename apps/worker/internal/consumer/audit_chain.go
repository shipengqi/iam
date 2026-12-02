package consumer

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// AuditChainHead is the per-tenant linear chain tip. It is locked and updated
// in the same transaction as the audit row and its consumer receipt.
type AuditChainHead struct {
	TenantID  string `gorm:"primaryKey;size:64"`
	Sequence  int64
	HeadHash  string `gorm:"size:64"`
	UpdatedAt time.Time
}

func (AuditChainHead) TableName() string { return "audit_chain_heads" }

// AuditCheckpoint is an exportable, signed view of a chain tip. The signature
// key must live outside the database; a hash chain alone cannot detect a
// database administrator who rewrites both logs and head rows.
type AuditCheckpoint struct {
	ID        string    `gorm:"primaryKey;size:64"`
	TenantID  string    `gorm:"size:64;index:idx_audit_checkpoint_tenant,priority:2;uniqueIndex:idx_audit_checkpoint,priority:1"`
	Sequence  int64     `gorm:"uniqueIndex:idx_audit_checkpoint,priority:2"`
	HeadHash  string    `gorm:"size:64"`
	Signature string    `gorm:"size:128"`
	CreatedAt time.Time `gorm:"index:idx_audit_checkpoint_tenant,priority:2"`
}

func (AuditCheckpoint) TableName() string { return "audit_checkpoints" }

// CheckpointSigner protects an exported tip with a key outside the database.
type CheckpointSigner interface {
	Sign(tenantID string, sequence int64, headHash string, createdAt time.Time) (string, error)
	Verify(tenantID string, sequence int64, headHash string, createdAt time.Time, signature string) error
}

// HMACCheckpointSigner is the default signer. Keep the key in a restricted
// configuration file, never in the audited database.
type HMACCheckpointSigner struct{ key []byte }

func NewHMACCheckpointSigner(key []byte) (*HMACCheckpointSigner, error) {
	if len(key) < 16 {
		return nil, errors.New("consumer: checkpoint key must be at least 16 bytes")
	}
	return &HMACCheckpointSigner{key: append([]byte(nil), key...)}, nil
}

func (s *HMACCheckpointSigner) payload(tenantID string, sequence int64, headHash string, createdAt time.Time) string {
	return strings.Join([]string{
		tenantID, strconv.FormatInt(sequence, 10), headHash,
		createdAt.UTC().Format(time.RFC3339Nano),
	}, "|")
}

func (s *HMACCheckpointSigner) mac(tenantID string, sequence int64, headHash string, createdAt time.Time) []byte {
	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write([]byte(s.payload(tenantID, sequence, headHash, createdAt)))
	return mac.Sum(nil)
}

func (s *HMACCheckpointSigner) Sign(tenantID string, sequence int64, headHash string, createdAt time.Time) (string, error) {
	return hex.EncodeToString(s.mac(tenantID, sequence, headHash, createdAt)), nil
}

func (s *HMACCheckpointSigner) Verify(tenantID string, sequence int64, headHash string, createdAt time.Time, signature string) error {
	got, err := hex.DecodeString(signature)
	if err != nil || !hmac.Equal(got, s.mac(tenantID, sequence, headHash, createdAt)) {
		return errors.New("consumer: checkpoint signature mismatch")
	}
	return nil
}

// AuditChain verifies linear chains and exports signed checkpoints.
type AuditChain struct {
	store  *db.Store
	signer CheckpointSigner
}

func NewAuditChain(store *db.Store, signer CheckpointSigner) *AuditChain {
	return &AuditChain{store: store, signer: signer}
}

func checkpointID(tenantID string, sequence int64) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d", tenantID, sequence)))
	return hex.EncodeToString(sum[:])
}

// ExportCheckpoint signs the current head after re-verifying the whole chain.
func (c *AuditChain) ExportCheckpoint(ctx context.Context, tenantID string) (AuditCheckpoint, error) {
	var saved AuditCheckpoint
	if tenantID == "" {
		return saved, fmt.Errorf("consumer: checkpoint tenant required")
	}
	if c == nil || c.store == nil || c.signer == nil {
		return saved, ErrCheckpointSignerMissing
	}
	err := withSystemDB(ctx, c.store, "audit checkpoint export", func(q *gorm.DB) error {
		var head AuditChainHead
		if err := q.First(&head, "tenant_id = ?", tenantID).Error; err != nil {
			return err
		}
		if _, err := verifyChainInTx(q, tenantID, -1); err != nil {
			return err
		}
		// Truncate to the database timestamp precision so a round trip cannot
		// change the signed payload.
		now := time.Now().UTC().Truncate(time.Microsecond)
		signature, err := c.signer.Sign(tenantID, head.Sequence, head.HeadHash, now)
		if err != nil {
			return err
		}
		saved = AuditCheckpoint{
			ID: checkpointID(tenantID, head.Sequence), TenantID: tenantID,
			Sequence: head.Sequence, HeadHash: head.HeadHash,
			Signature: signature, CreatedAt: now,
		}
		if err := q.Clauses(clause.OnConflict{DoNothing: true}).Create(&saved).Error; err != nil {
			return err
		}
		var stored AuditCheckpoint
		if err := q.First(&stored, "id = ?", saved.ID).Error; err != nil {
			return err
		}
		// Re-exporting the same head creates a fresh signature (the timestamp
		// is part of the signed payload); only a different head is a conflict.
		if stored.HeadHash != saved.HeadHash {
			return errors.New("consumer: checkpoint already exists for a different head")
		}
		saved = stored
		return nil
	})
	return saved, err
}

// ExportAll exports one checkpoint per tenant with a chain head.
func (c *AuditChain) ExportAll(ctx context.Context) ([]AuditCheckpoint, error) {
	var tenants []string
	err := withSystemDB(ctx, c.store, "audit checkpoint tenant scan", func(q *gorm.DB) error {
		return q.Model(&AuditChainHead{}).Order("tenant_id").Pluck("tenant_id", &tenants).Error
	})
	if err != nil {
		return nil, err
	}
	out := make([]AuditCheckpoint, 0, len(tenants))
	for _, tenantID := range tenants {
		cp, err := c.ExportCheckpoint(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		out = append(out, cp)
	}
	return out, nil
}

// Verify re-walks every row for the tenant and compares the result with the
// locked head. A forked chain, missing sequence or stale head fails.
func (c *AuditChain) Verify(ctx context.Context, tenantID string) (AuditChainHead, error) {
	var head AuditChainHead
	if tenantID == "" {
		return head, fmt.Errorf("consumer: verify tenant required")
	}
	err := withSystemDB(ctx, c.store, "audit chain verification", func(q *gorm.DB) error {
		var err error
		head, err = chainHeadInTx(q, tenantID)
		if err != nil {
			return err
		}
		_, err = verifyChainInTx(q, tenantID, -1)
		return err
	})
	return head, err
}

// VerifyCheckpoint checks the signature, then re-walks the chain up to the
// checkpointed sequence. Rewriting history after export cannot keep the
// signature valid unless the external key is also compromised.
func (c *AuditChain) VerifyCheckpoint(ctx context.Context, tenantID string) (AuditCheckpoint, error) {
	var cp AuditCheckpoint
	if c == nil || c.store == nil || c.signer == nil {
		return cp, ErrCheckpointSignerMissing
	}
	err := withSystemDB(ctx, c.store, "audit checkpoint verification", func(q *gorm.DB) error {
		if err := q.Where("tenant_id = ?", tenantID).Order("created_at DESC, sequence DESC").First(&cp).Error; err != nil {
			return err
		}
		if err := c.signer.Verify(cp.TenantID, cp.Sequence, cp.HeadHash, cp.CreatedAt, cp.Signature); err != nil {
			return err
		}
		head, err := chainHeadInTx(q, tenantID)
		if err != nil {
			return err
		}
		if head.Sequence < cp.Sequence {
			return errors.New("consumer: chain head is behind checkpoint")
		}
		hash, err := verifyChainInTx(q, tenantID, cp.Sequence)
		if err != nil {
			return err
		}
		if hash != cp.HeadHash {
			return errors.New("consumer: checkpoint head does not match verified chain")
		}
		return nil
	})
	return cp, err
}

func chainHeadInTx(q *gorm.DB, tenantID string) (AuditChainHead, error) {
	var head AuditChainHead
	err := q.First(&head, "tenant_id = ?", tenantID).Error
	return head, err
}

// verifyChainInTx walks rows in sequence order. upTo < 0 means compare with
// the current head; otherwise it verifies a checkpoint prefix only.
func verifyChainInTx(q *gorm.DB, tenantID string, upTo int64) (string, error) {
	query := q.Where("tenant_id = ?", tenantID)
	if upTo >= 0 {
		query = query.Where("sequence <= ?", upTo)
	}
	var rows []domain.AuditLog
	if err := query.Order("sequence").Find(&rows).Error; err != nil {
		return "", err
	}
	var expected int64
	prev := ""
	for _, row := range rows {
		if row.Sequence <= 0 || row.Sequence != expected+1 {
			return "", fmt.Errorf("consumer: non-linear audit sequence at %d (expected %d)", row.Sequence, expected+1)
		}
		event, err := auditEventFromRow(row)
		if err != nil {
			return "", err
		}
		hash := AuditHash(prev, event)
		if hash != row.Hash && len(event.Details) == 0 {
			// Pre-F2 rows hashed an absent details map as JSON null.
			legacy := event
			legacy.Details = nil
			hash = AuditHash(prev, legacy)
		}
		if hash != row.Hash {
			return "", fmt.Errorf("consumer: audit hash mismatch at sequence %d", row.Sequence)
		}
		prev = row.Hash
		expected = row.Sequence
	}
	if upTo >= 0 {
		if expected != upTo {
			return "", fmt.Errorf("consumer: chain has %d rows, checkpoint expects %d", expected, upTo)
		}
		return prev, nil
	}
	head, err := chainHeadInTx(q, tenantID)
	if err != nil {
		return "", err
	}
	if expected != head.Sequence || prev != head.HeadHash {
		return "", errors.New("consumer: verified chain does not match stored head")
	}
	return prev, nil
}

// auditEventFromRow reverses the canonical metadata projection used by
// GormAuditSink so the stored hash can be recomputed independently.
func auditEventFromRow(row domain.AuditLog) (notify.AuditEvent, error) {
	details := map[string]any{}
	if row.Metadata != "" {
		if err := json.Unmarshal([]byte(row.Metadata), &details); err != nil {
			return notify.AuditEvent{}, err
		}
	}
	outcome, _ := details["outcome"].(string)
	occurred := row.CreatedAt
	if raw, ok := details["occurred_at"].(string); ok {
		if parsed, err := time.Parse(time.RFC3339Nano, raw); err == nil {
			occurred = parsed.UTC()
		}
	}
	delete(details, "outcome")
	delete(details, "occurred_at")
	return notify.AuditEvent{
		ID: row.EventID, TenantID: row.TenantID, ActorID: row.ActorID,
		Action: row.Action, Resource: row.Target, Outcome: outcome,
		IP: row.IP, UserAgent: row.UserAgent, Details: details,
		OccurredAt: occurred,
	}, nil
}

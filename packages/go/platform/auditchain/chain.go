package auditchain

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Head 是每租户的线性链尾，与审计行、消费回执在同一事务内加锁更新。
type Head struct {
	TenantID  string `gorm:"primaryKey;size:64"`
	Sequence  int64
	HeadHash  string `gorm:"size:64"`
	UpdatedAt time.Time
}

func (Head) TableName() string { return "audit_chain_heads" }

// Checkpoint 是可导出的、带签名的链尾视图。签名密钥必须在数据库之外。
type Checkpoint struct {
	ID        string    `gorm:"primaryKey;size:64"`
	TenantID  string    `gorm:"size:64;index:idx_audit_checkpoint_tenant,priority:2;uniqueIndex:idx_audit_checkpoint,priority:1"`
	Sequence  int64     `gorm:"uniqueIndex:idx_audit_checkpoint,priority:2"`
	HeadHash  string    `gorm:"size:64"`
	Signature string    `gorm:"size:128"`
	CreatedAt time.Time `gorm:"index:idx_audit_checkpoint_tenant,priority:2"`
}

func (Checkpoint) TableName() string { return "audit_checkpoints" }

// CheckpointSigner 用带外密钥保护导出的链尾。
type CheckpointSigner interface {
	Sign(tenantID string, sequence int64, headHash string, createdAt time.Time) (string, error)
	Verify(tenantID string, sequence int64, headHash string, createdAt time.Time, signature string) error
}

// HMACCheckpointSigner 是默认实现，密钥不得进入被审计的数据库。
type HMACCheckpointSigner struct{ key []byte }

func NewHMACCheckpointSigner(key []byte) (*HMACCheckpointSigner, error) {
	if len(key) < 16 {
		return nil, errors.New("auditchain: checkpoint key must be at least 16 bytes")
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
		return errors.New("auditchain: checkpoint signature mismatch")
	}
	return nil
}

// Chain 校验线性链并导出签名检查点。写入侧与管理端共用同一实现。
type Chain struct {
	store  *db.Store
	signer CheckpointSigner
}

func New(store *db.Store, signer CheckpointSigner) *Chain {
	return &Chain{store: store, signer: signer}
}

func checkpointID(tenantID string, sequence int64) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d", tenantID, sequence)))
	return hex.EncodeToString(sum[:])
}

// within 在可重复读事务内执行链校验/导出：链头与逐批扫描必须看到同一个
// 一致快照，否则并发写入提交后会出现「链头已前进、行还没扫到」的假失配。
func (c *Chain) within(ctx context.Context, reason string, fn func(*gorm.DB) error) error {
	if c == nil || c.store == nil {
		return errors.New("auditchain: store is not configured")
	}
	sysCtx := domain.WithSystemCall(ctx)
	spec, err := db.System(reason)
	if err != nil {
		return err
	}
	return c.store.Within(sysCtx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead}, func(txctx context.Context) error {
		q, err := c.store.Query(txctx, spec)
		if err != nil {
			return err
		}
		return fn(q)
	})
}

// ExportCheckpoint 在重验整条链后签出当前链尾。
func (c *Chain) ExportCheckpoint(ctx context.Context, tenantID string) (Checkpoint, error) {
	var saved Checkpoint
	if tenantID == "" {
		return saved, fmt.Errorf("auditchain: checkpoint tenant required")
	}
	if c == nil || c.store == nil || c.signer == nil {
		return saved, ErrCheckpointSignerMissing
	}
	err := c.within(ctx, "audit checkpoint export", func(q *gorm.DB) error {
		// 只签名 verifyChainInTx 实际核对过的链头，避免快照外读到更靠后的头。
		_, head, err := verifyChainInTx(q, tenantID, -1)
		if err != nil {
			return err
		}
		now := time.Now().UTC().Truncate(time.Microsecond)
		signature, err := c.signer.Sign(tenantID, head.Sequence, head.HeadHash, now)
		if err != nil {
			return err
		}
		saved = Checkpoint{
			ID: checkpointID(tenantID, head.Sequence), TenantID: tenantID,
			Sequence: head.Sequence, HeadHash: head.HeadHash,
			Signature: signature, CreatedAt: now,
		}
		if err := q.Clauses(clause.OnConflict{DoNothing: true}).Create(&saved).Error; err != nil {
			return err
		}
		var stored Checkpoint
		if err := q.First(&stored, "id = ?", saved.ID).Error; err != nil {
			return err
		}
		if stored.HeadHash != saved.HeadHash {
			return errors.New("auditchain: checkpoint already exists for a different head")
		}
		saved = stored
		return nil
	})
	return saved, err
}

// ExportAll 为每个有链尾的租户签出一个检查点。
func (c *Chain) ExportAll(ctx context.Context) ([]Checkpoint, error) {
	var tenants []string
	err := c.within(ctx, "audit checkpoint tenant scan", func(q *gorm.DB) error {
		return q.Model(&Head{}).Order("tenant_id").Pluck("tenant_id", &tenants).Error
	})
	if err != nil {
		return nil, err
	}
	out := make([]Checkpoint, 0, len(tenants))
	for _, tenantID := range tenants {
		cp, err := c.ExportCheckpoint(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		out = append(out, cp)
	}
	return out, nil
}

// Verify 重走每一行并与锁定的链尾比对。分叉、缺序列或陈旧链尾都会失败。
func (c *Chain) Verify(ctx context.Context, tenantID string) (Head, error) {
	var head Head
	if tenantID == "" {
		return head, fmt.Errorf("auditchain: verify tenant required")
	}
	err := c.within(ctx, "audit chain verification", func(q *gorm.DB) error {
		var err error
		_, head, err = verifyChainInTx(q, tenantID, -1)
		return err
	})
	return head, err
}

// VerifyCheckpoint 先验签名，再重走到检查点序列。
func (c *Chain) VerifyCheckpoint(ctx context.Context, tenantID string) (Checkpoint, error) {
	var cp Checkpoint
	if c == nil || c.store == nil || c.signer == nil {
		return cp, ErrCheckpointSignerMissing
	}
	err := c.within(ctx, "audit checkpoint verification", func(q *gorm.DB) error {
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
			return errors.New("auditchain: chain head is behind checkpoint")
		}
		hash, _, err := verifyChainInTx(q, tenantID, cp.Sequence)
		if err != nil {
			return err
		}
		if hash != cp.HeadHash {
			return errors.New("auditchain: checkpoint head does not match verified chain")
		}
		return nil
	})
	return cp, err
}

func chainHeadInTx(q *gorm.DB, tenantID string) (Head, error) {
	var head Head
	err := q.First(&head, "tenant_id = ?", tenantID).Error
	return head, err
}

const auditVerifyBatch = 1000

// verifyChainInTx 按序列分批遍历，避免大租户一次物化全部行。
// upTo < 0 表示与当前链尾比对并返回该链头；否则只校验检查点前缀。
func verifyChainInTx(q *gorm.DB, tenantID string, upTo int64) (string, Head, error) {
	var expected int64
	prev := ""
	codec := Codec{}
	for {
		query := q.Session(&gorm.Session{NewDB: true}).Model(&domain.AuditLog{}).
			Where("tenant_id = ?", tenantID).Where("sequence > ?", expected)
		if upTo >= 0 {
			query = query.Where("sequence <= ?", upTo)
		}
		var rows []domain.AuditLog
		if err := query.Order("sequence").Limit(auditVerifyBatch).Find(&rows).Error; err != nil {
			return "", Head{}, err
		}
		for _, row := range rows {
			if row.Sequence <= 0 || row.Sequence != expected+1 {
				return "", Head{}, fmt.Errorf("auditchain: non-linear audit sequence at %d (expected %d)", row.Sequence, expected+1)
			}
			hash, err := codec.VerifyRow(prev, row)
			if err != nil {
				return "", Head{}, fmt.Errorf("auditchain: audit hash mismatch at sequence %d: %w", row.Sequence, err)
			}
			prev = hash
			expected = row.Sequence
		}
		if len(rows) < auditVerifyBatch {
			break
		}
	}
	if upTo >= 0 {
		if expected != upTo {
			return "", Head{}, fmt.Errorf("auditchain: chain has %d rows, checkpoint expects %d", expected, upTo)
		}
		return prev, Head{}, nil
	}
	head, err := chainHeadInTx(q, tenantID)
	if err != nil {
		return "", Head{}, err
	}
	if expected != head.Sequence || prev != head.HeadHash {
		return "", Head{}, errors.New("auditchain: verified chain does not match stored head")
	}
	return prev, head, nil
}

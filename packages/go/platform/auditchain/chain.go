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

// Verification 是链校验结果。Head 是已核对的当前链头；Checkpoint 是最新
// 存储的检查点（若有）；Incremental 表示前缀由已签名检查点锚定、只重算了
// 检查点之后的增量部分。完整篡改检测使用 Verify / VerifyWithCheckpoint。
type Verification struct {
	Head        Head
	Checkpoint  *Checkpoint
	Incremental bool
}

// ErrCheckpointNotFound 表示该租户尚无已存储的签名检查点。
var ErrCheckpointNotFound = errors.New("auditchain: checkpoint not found")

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

// ExportCheckpoint 校验链后签出当前链尾。已有可信签名检查点时以它为锚点
// 做增量校验（结构核对检查点前缀 + 重算后缀）；尚无检查点时做完整校验。
func (c *Chain) ExportCheckpoint(ctx context.Context, tenantID string) (Checkpoint, error) {
	var saved Checkpoint
	if tenantID == "" {
		return saved, fmt.Errorf("auditchain: checkpoint tenant required")
	}
	if c == nil || c.store == nil || c.signer == nil {
		return saved, ErrCheckpointSignerMissing
	}
	err := c.within(ctx, "audit checkpoint export", func(q *gorm.DB) error {
		var verification Verification
		if err := c.verifyIncrementalInTx(q, tenantID, &verification); err != nil {
			return err
		}
		// 只签名校验实际核对过的链头，避免快照外读到更靠后的头。
		head := verification.Head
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
	return c.ExportAllWithTimeout(ctx, 0)
}

// ExportAllWithTimeout 为每个有链尾的租户签出一个检查点。perTenant > 0 时
// 每个租户使用独立的超时预算，不共享整批截止时间；单个租户失败不会阻止
// 其他租户继续导出，已成功的检查点仍返回，错误聚合返回。
func (c *Chain) ExportAllWithTimeout(ctx context.Context, perTenant time.Duration) ([]Checkpoint, error) {
	var tenants []string
	err := c.within(ctx, "audit checkpoint tenant scan", func(q *gorm.DB) error {
		return q.Model(&Head{}).Order("tenant_id").Pluck("tenant_id", &tenants).Error
	})
	if err != nil {
		return nil, err
	}
	out := make([]Checkpoint, 0, len(tenants))
	var errs []error
	for _, tenantID := range tenants {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		exportCtx := ctx
		cancel := func() {}
		if perTenant > 0 {
			exportCtx, cancel = context.WithTimeout(ctx, perTenant)
		}
		cp, err := c.ExportCheckpoint(exportCtx, tenantID)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("tenant %s: %w", tenantID, err))
			continue
		}
		out = append(out, cp)
	}
	return out, errors.Join(errs...)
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

// VerifyWithCheckpoint 在同一个可重复读快照内做一次完整链扫描，并核对最新
// 检查点签名及其序列处的规范哈希。管理 API 用它避免「整链 + 检查点前缀」
// 两次扫描，同时保留对任意前缀篡改/截断的完整检测。
func (c *Chain) VerifyWithCheckpoint(ctx context.Context, tenantID string) (Verification, error) {
	var v Verification
	if tenantID == "" {
		return v, fmt.Errorf("auditchain: verify tenant required")
	}
	if c == nil || c.store == nil || c.signer == nil {
		return v, ErrCheckpointSignerMissing
	}
	err := c.within(ctx, "audit chain verification", func(q *gorm.DB) error {
		cp, found, err := latestCheckpointInTx(q, tenantID)
		if err != nil {
			return err
		}
		if !found {
			_, head, err := verifyFullChainInTx(q, tenantID, nil)
			if err != nil {
				return err
			}
			v = Verification{Head: head}
			return nil
		}
		outcome, head, err := verifyFullChainInTx(q, tenantID, &cp.Sequence)
		if err != nil {
			return err
		}
		v = Verification{Head: head, Checkpoint: &cp}
		if head.Sequence < cp.Sequence {
			return errors.New("auditchain: chain head is behind checkpoint")
		}
		if err := c.signer.Verify(cp.TenantID, cp.Sequence, cp.HeadHash, cp.CreatedAt, cp.Signature); err != nil {
			return err
		}
		if !outcome.captured || outcome.capturedHash != cp.HeadHash {
			return errors.New("auditchain: checkpoint head does not match verified chain")
		}
		return nil
	})
	return v, err
}

// VerifyIncremental 以最新已签名检查点为可信锚点做增量校验：先核对锚点
// 前缀结构（行数完整且锚点行哈希一致），再从检查点哈希重算后缀到链头。
// 尚无检查点时退回完整校验；检查点不可用或签名不匹配时 fail-closed。
func (c *Chain) VerifyIncremental(ctx context.Context, tenantID string) (Verification, error) {
	var v Verification
	if tenantID == "" {
		return v, fmt.Errorf("auditchain: verify tenant required")
	}
	if c == nil || c.store == nil {
		return v, errors.New("auditchain: store is not configured")
	}
	err := c.within(ctx, "audit incremental chain verification", func(q *gorm.DB) error {
		return c.verifyIncrementalInTx(q, tenantID, &v)
	})
	return v, err
}

func (c *Chain) verifyIncrementalInTx(q *gorm.DB, tenantID string, v *Verification) error {
	cp, found, err := latestCheckpointInTx(q, tenantID)
	if err != nil {
		return err
	}
	if !found {
		_, head, err := verifyFullChainInTx(q, tenantID, nil)
		if err != nil {
			return err
		}
		*v = Verification{Head: head}
		return nil
	}
	*v = Verification{Checkpoint: &cp}
	if c.signer == nil {
		return ErrCheckpointSignerMissing
	}
	if err := c.signer.Verify(cp.TenantID, cp.Sequence, cp.HeadHash, cp.CreatedAt, cp.Signature); err != nil {
		return err
	}
	head, err := chainHeadInTx(q, tenantID)
	if err != nil {
		return err
	}
	*v = Verification{Head: head, Checkpoint: &cp, Incremental: true}
	if head.Sequence < cp.Sequence {
		return errors.New("auditchain: chain head is behind checkpoint")
	}
	if err := checkCheckpointPrefixInTx(q, tenantID, cp); err != nil {
		return err
	}
	outcome, err := scanChainInTx(q, tenantID, cp.Sequence, cp.HeadHash, -1, nil)
	if err != nil {
		return err
	}
	if outcome.sequence != head.Sequence || outcome.hash != head.HeadHash {
		return errors.New("auditchain: verified chain does not match stored head")
	}
	return nil
}

func checkCheckpointPrefixInTx(q *gorm.DB, tenantID string, cp Checkpoint) error {
	if cp.Sequence == 0 {
		if cp.HeadHash != "" {
			return errors.New("auditchain: checkpoint anchor does not match empty chain")
		}
		return nil
	}
	var count int64
	if err := q.Session(&gorm.Session{NewDB: true}).Model(&domain.AuditLog{}).
		Where("tenant_id = ? AND sequence >= 1 AND sequence <= ?", tenantID, cp.Sequence).
		Count(&count).Error; err != nil {
		return err
	}
	if count != cp.Sequence {
		return fmt.Errorf("auditchain: checkpoint prefix has %d rows, want %d", count, cp.Sequence)
	}
	var anchor domain.AuditLog
	if err := q.Session(&gorm.Session{NewDB: true}).Select("sequence", "hash").
		Where("tenant_id = ? AND sequence = ?", tenantID, cp.Sequence).
		Take(&anchor).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return fmt.Errorf("auditchain: checkpoint anchor sequence %d is missing", cp.Sequence)
		}
		return err
	}
	if anchor.Hash != cp.HeadHash {
		return errors.New("auditchain: checkpoint anchor hash does not match stored row")
	}
	return nil
}

// VerifyCheckpoint 先验签名，再从创世重走到检查点序列。
func (c *Chain) VerifyCheckpoint(ctx context.Context, tenantID string) (Checkpoint, error) {
	var cp Checkpoint
	if c == nil || c.store == nil || c.signer == nil {
		return cp, ErrCheckpointSignerMissing
	}
	err := c.within(ctx, "audit checkpoint verification", func(q *gorm.DB) error {
		latest, found, err := latestCheckpointInTx(q, tenantID)
		if err != nil {
			return err
		}
		if !found {
			return ErrCheckpointNotFound
		}
		cp = latest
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

func latestCheckpointInTx(q *gorm.DB, tenantID string) (Checkpoint, bool, error) {
	var cp Checkpoint
	err := q.Where("tenant_id = ?", tenantID).Order("created_at DESC, sequence DESC").First(&cp).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return Checkpoint{}, false, nil
	}
	if err != nil {
		return Checkpoint{}, false, err
	}
	if cp.ID == "" {
		return Checkpoint{}, false, nil
	}
	return cp, true, nil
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
	if upTo >= 0 {
		outcome, err := scanChainInTx(q, tenantID, 0, "", upTo, nil)
		if err != nil {
			return "", Head{}, err
		}
		return outcome.hash, Head{}, nil
	}
	outcome, head, err := verifyFullChainInTx(q, tenantID, nil)
	if err != nil {
		return "", Head{}, err
	}
	return outcome.hash, head, nil
}

func verifyFullChainInTx(q *gorm.DB, tenantID string, captureSeq *int64) (scanOutcome, Head, error) {
	outcome, err := scanChainInTx(q, tenantID, 0, "", -1, captureSeq)
	if err != nil {
		return scanOutcome{}, Head{}, err
	}
	head, err := chainHeadInTx(q, tenantID)
	if err != nil {
		return scanOutcome{}, Head{}, err
	}
	if outcome.sequence != head.Sequence || outcome.hash != head.HeadHash {
		return scanOutcome{}, Head{}, errors.New("auditchain: verified chain does not match stored head")
	}
	return outcome, head, nil
}

type scanOutcome struct {
	sequence     int64
	hash         string
	captured     bool
	capturedHash string
}

type chainLoader func(after int64, limit int) ([]domain.AuditLog, error)

// walkChainBatches 从可信锚点 (startSeq, startHash) 开始按序列逐批重算。
// upTo >= 0 时只校验到该序列；captureSeq 非空时记录该序列的规范哈希。
func walkChainBatches(startSeq int64, startHash string, upTo int64, captureSeq *int64, load chainLoader) (scanOutcome, error) {
	outcome := scanOutcome{sequence: startSeq, hash: startHash}
	if captureSeq != nil && *captureSeq == startSeq {
		outcome.captured = true
		outcome.capturedHash = startHash
	}
	prev := startHash
	expected := startSeq
	codec := Codec{}
	for {
		rows, err := load(expected, auditVerifyBatch)
		if err != nil {
			return scanOutcome{}, err
		}
		for _, row := range rows {
			if row.Sequence <= 0 || row.Sequence != expected+1 {
				return scanOutcome{}, fmt.Errorf("auditchain: non-linear audit sequence at %d (expected %d)", row.Sequence, expected+1)
			}
			hash, err := codec.VerifyRow(prev, row)
			if err != nil {
				return scanOutcome{}, fmt.Errorf("auditchain: audit hash mismatch at sequence %d: %w", row.Sequence, err)
			}
			prev = hash
			expected = row.Sequence
			if captureSeq != nil && expected == *captureSeq {
				outcome.captured = true
				outcome.capturedHash = hash
			}
		}
		if len(rows) < auditVerifyBatch {
			break
		}
	}
	if upTo >= 0 && expected != upTo {
		return scanOutcome{}, fmt.Errorf("auditchain: chain has %d rows, checkpoint expects %d", expected, upTo)
	}
	outcome.sequence = expected
	outcome.hash = prev
	return outcome, nil
}

func scanChainInTx(q *gorm.DB, tenantID string, startSeq int64, startHash string, upTo int64, captureSeq *int64) (scanOutcome, error) {
	load := func(after int64, limit int) ([]domain.AuditLog, error) {
		query := q.Session(&gorm.Session{NewDB: true}).Model(&domain.AuditLog{}).
			Where("tenant_id = ?", tenantID).Where("sequence > ?", after)
		if upTo >= 0 {
			query = query.Where("sequence <= ?", upTo)
		}
		var rows []domain.AuditLog
		if err := query.Order("sequence").Limit(limit).Find(&rows).Error; err != nil {
			return nil, err
		}
		return rows, nil
	}
	return walkChainBatches(startSeq, startHash, upTo, captureSeq, load)
}

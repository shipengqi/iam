package service

import (
	"context"
	"strings"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/auditchain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// AuditVerifyResult 是链校验结果。Valid=false 只会在底层明确失败时出现，
// 失败原因在 Reason 中给出，不把错误吞成「通过」。
// sequence/head_hash 始终是当前已核对链头；检查点单独用 checkpoint_* 表达，
// 不能用检查点序号覆盖链头。
type AuditVerifyResult struct {
	Valid              bool   `json:"valid"`
	Sequence           int64  `json:"sequence"`
	HeadHash           string `json:"head_hash"`
	CheckpointVerified bool   `json:"checkpoint_verified"`
	CheckpointSequence int64  `json:"checkpoint_sequence,omitempty"`
	CheckpointHash     string `json:"checkpoint_hash,omitempty"`
	Reason             string `json:"reason,omitempty"`
}

// AuditService 提供只读审计查询、导出与完整性校验。
// 租户从上下文解析；校验器与 worker 共用 platform/auditchain，唯一真相源。
type AuditService struct {
	repo  *repository.GormAuditRepository
	chain *auditchain.Chain
}

// NewAuditService 构造审计服务。校验器为可选：checkpointKey 为空时 verify 返回 503，
// 不退化成「只校验哈希链就算通过」（检查点签名是这个系统防 DBA 篡改的关键）。
// 密钥已在启动配置阶段校验；这里再做一次长度校验，保证构造期 fail-closed。
func NewAuditService(repo *repository.GormAuditRepository, store *db.Store, checkpointKey []byte) (*AuditService, error) {
	s := &AuditService{repo: repo}
	if len(checkpointKey) > 0 {
		signer, err := auditchain.NewHMACCheckpointSigner(checkpointKey)
		if err != nil {
			return nil, err
		}
		if store != nil {
			s.chain = auditchain.New(store, signer)
		}
	}
	return s, nil
}

func (s *AuditService) requireTenant(ctx context.Context) (string, error) {
	tid, err := db.ResolveTenant(ctx)
	if err != nil {
		return "", response.NewAPIError(response.CodeTenantMissing, "tenant context is required", nil)
	}
	return tid, nil
}

// List 返回一页审计行。
func (s *AuditService) List(ctx context.Context, f repository.AuditFilter) ([]domain.AuditLog, error) {
	if _, err := s.requireTenant(ctx); err != nil {
		return nil, err
	}
	if s == nil || s.repo == nil {
		return nil, response.NewAPIError(response.CodeStateUnavailable, "audit repository not configured", nil)
	}
	return s.repo.List(ctx, f)
}

// ExportCSV 返回过滤结果的 CSV 文本。
func (s *AuditService) ExportCSV(ctx context.Context, f repository.AuditFilter) (string, error) {
	if _, err := s.requireTenant(ctx); err != nil {
		return "", err
	}
	if s == nil || s.repo == nil {
		return "", response.NewAPIError(response.CodeStateUnavailable, "audit repository not configured", nil)
	}
	rows, err := s.repo.Export(ctx, f)
	if err != nil {
		if strings.Contains(err.Error(), "exceeds") {
			return "", response.NewAPIError(response.CodeValidation, err.Error(), nil)
		}
		return "", err
	}
	return repository.AuditCSV(rows), nil
}

// Verify 在同一个一致快照内做一次完整链校验并核对最新检查点签名。
// 没有校验器时返回 503（fail-closed），不返回「valid=true」。
func (s *AuditService) Verify(ctx context.Context) (AuditVerifyResult, error) {
	tenantID, err := s.requireTenant(ctx)
	if err != nil {
		return AuditVerifyResult{}, err
	}
	if s == nil || s.chain == nil {
		return AuditVerifyResult{}, response.NewAPIError(response.CodeStateUnavailable,
			"audit checkpoint verifier is not configured", nil)
	}
	verification, err := s.chain.VerifyWithCheckpoint(ctx, tenantID)
	return auditVerifyResultFrom(verification, err), nil
}

func auditVerifyResultFrom(verification auditchain.Verification, err error) AuditVerifyResult {
	result := AuditVerifyResult{
		Valid:    err == nil,
		Sequence: verification.Head.Sequence,
		HeadHash: verification.Head.HeadHash,
	}
	if verification.Checkpoint != nil {
		result.CheckpointSequence = verification.Checkpoint.Sequence
		result.CheckpointHash = verification.Checkpoint.HeadHash
	}
	if err != nil {
		result.Reason = err.Error()
		return result
	}
	result.CheckpointVerified = verification.Checkpoint != nil
	return result
}

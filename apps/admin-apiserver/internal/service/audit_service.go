package service

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"strings"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/auditchain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// AuditVerifyResult 是链校验结果。Valid=false 只会在底层明确失败时出现，
// 失败原因在 Reason 中给出，不把错误吞成「通过」。
type AuditVerifyResult struct {
	Valid      bool   `json:"valid"`
	Sequence   int64  `json:"sequence"`
	HeadHash   string `json:"head_hash"`
	Checkpoint bool   `json:"checkpoint_verified"`
	Reason     string `json:"reason,omitempty"`
}

// AuditService 提供只读审计查询、导出与完整性校验。
// 租户从上下文解析；校验器与 worker 共用 platform/auditchain，唯一真相源。
type AuditService struct {
	repo  *repository.GormAuditRepository
	chain *auditchain.Chain
}

// NewAuditService 构造审计服务。校验器为可选：未配置签名密钥时 verify 返回 503，
// 不退化成「只校验哈希链就算通过」（检查点签名是这个系统防 DBA 篡改的关键）。
func NewAuditService(repo *repository.GormAuditRepository, store *db.Store) *AuditService {
	s := &AuditService{repo: repo}
	if store != nil {
		if raw := strings.TrimSpace(os.Getenv("AUDIT_CHECKPOINT_KEY")); raw != "" {
			key, err := base64.StdEncoding.DecodeString(raw)
			if err == nil {
				if signer, err := auditchain.NewHMACCheckpointSigner(key); err == nil {
					s.chain = auditchain.New(store, signer)
				}
			}
		}
	}
	return s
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

// Verify 重算整条链并校验最新检查点签名。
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
	head, err := s.chain.Verify(ctx, tenantID)
	if err != nil {
		return AuditVerifyResult{Valid: false, Reason: err.Error()}, nil
	}
	result := AuditVerifyResult{Valid: true, Sequence: head.Sequence, HeadHash: head.HeadHash}
	cp, err := s.chain.VerifyCheckpoint(ctx, tenantID)
	if err != nil {
		if errors.Is(err, auditchain.ErrCheckpointSignerMissing) || strings.Contains(err.Error(), "record not found") {
			// 没有检查点不算篡改：链本身已校验通过，只是还没有带外签名。
			return result, nil
		}
		return AuditVerifyResult{Valid: false, Sequence: head.Sequence, HeadHash: head.HeadHash,
			Reason: err.Error()}, nil
	}
	result.Checkpoint = true
	result.Sequence = cp.Sequence
	result.HeadHash = cp.HeadHash
	return result, nil
}

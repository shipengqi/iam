package terms

import (
	"context"
	"crypto/rand"
	"fmt"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm/clause"
)

// GormStore 是生产持久化 adapter。所有访问经 db.QueryPort 注入租户条件。
type GormStore struct {
	queries db.QueryPort
}

func NewGormStore(queries db.QueryPort) *GormStore {
	if queries == nil {
		panic("terms: query port is required")
	}
	return &GormStore{queries: queries}
}

func (s *GormStore) scoped(ctx context.Context, tenantID string) (context.Context, error) {
	return db.BindTenant(ctx, tenantID)
}

// Active 只返回每个 kind 的最新生效版本。发布新版本不会删除旧版本，
// 因此「已生效」不等于「当前生效」：旧版本必须继续留在库里，但不能再
// 出现在强制同意集合中。排序与去重规则：effective_at 最大者优先，
// 同 effective_at 时 created_at 最新者优先，仍相同则以 id 兜底，
// 保证每个 kind 恰好返回一行。
func (s *GormStore) Active(ctx context.Context, tenantID string, now time.Time) ([]domain.TermsVersion, error) {
	bound, err := s.scoped(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	q, err := db.QueryTenant(bound, s.queries)
	if err != nil {
		return nil, err
	}
	var rows []domain.TermsVersion
	// 用 NOT EXISTS 而不是窗口函数：PostgreSQL/MySQL 都能把它压到
	// (tenant_id, kind, effective_at DESC) 索引上，也不依赖 MySQL 8。
	if err := q.Where("effective_at <= ?", now).
		Where(`NOT EXISTS (
			SELECT 1 FROM terms_versions AS newer
			WHERE newer.tenant_id = terms_versions.tenant_id
			  AND newer.kind = terms_versions.kind
			  AND newer.effective_at <= ?
			  AND (newer.effective_at > terms_versions.effective_at
			    OR (newer.effective_at = terms_versions.effective_at AND newer.created_at > terms_versions.created_at)
			    OR (newer.effective_at = terms_versions.effective_at AND newer.created_at = terms_versions.created_at AND newer.id > terms_versions.id))
		)`, now).
		Order("kind ASC, effective_at DESC, created_at DESC, id DESC").
		Find(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}

func (s *GormStore) Accepted(ctx context.Context, tenantID, userID string) ([]string, error) {
	bound, err := s.scoped(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	q, err := db.QueryTenant(bound, s.queries)
	if err != nil {
		return nil, err
	}
	var ids []string
	if err := q.Model(&domain.UserTermsAcceptance{}).
		Where("user_id = ?", userID).Pluck("version_id", &ids).Error; err != nil {
		return nil, err
	}
	return ids, nil
}

func (s *GormStore) Accept(ctx context.Context, tenantID, userID string, versionIDs []string, ip, ua string, now time.Time) error {
	bound, err := s.scoped(ctx, tenantID)
	if err != nil {
		return err
	}
	q, err := db.QueryTenant(bound, s.queries)
	if err != nil {
		return err
	}
	rows := make([]domain.UserTermsAcceptance, 0, len(versionIDs))
	for _, id := range versionIDs {
		rowID, err := newID()
		if err != nil {
			return err
		}
		rows = append(rows, domain.UserTermsAcceptance{
			ID: rowID, TenantID: tenantID, UserID: userID, VersionID: id,
			IP: ip, UserAgent: ua, AcceptedAt: now,
		})
	}
	return q.Clauses(clause.OnConflict{DoNothing: true}).Create(&rows).Error
}

func newID() (string, error) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("terms: generate id: %w", err)
	}
	return fmt.Sprintf("ta_%x", buf), nil
}

var _ Store = (*GormStore)(nil)

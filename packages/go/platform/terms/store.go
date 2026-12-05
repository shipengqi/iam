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
	if err := q.Where("effective_at <= ?", now).Find(&rows).Error; err != nil {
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

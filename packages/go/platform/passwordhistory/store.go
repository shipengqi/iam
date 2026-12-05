package passwordhistory

import (
	"context"
	"crypto/rand"
	"fmt"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// GormStore 是生产持久化 adapter。所有查询都经 db.QueryPort，
// 租户条件由可信 context 注入；调用方把 Append 放进账号写事务即获得原子性。
type GormStore struct {
	queries db.QueryPort
}

func NewGormStore(queries db.QueryPort) *GormStore {
	if queries == nil {
		panic("passwordhistory: query port is required")
	}
	return &GormStore{queries: queries}
}

func (s *GormStore) scoped(ctx context.Context, tenantID string) (context.Context, error) {
	return db.BindTenant(ctx, tenantID)
}

func (s *GormStore) List(ctx context.Context, tenantID, userID string, limit int) ([]string, error) {
	if limit <= 0 {
		return nil, nil
	}
	bound, err := s.scoped(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	q, err := db.QueryTenant(bound, s.queries)
	if err != nil {
		return nil, err
	}
	var rows []domain.PasswordHistory
	if err := q.Where("user_id = ?", userID).
		Order("created_at DESC, id DESC").Limit(limit).
		Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]string, 0, len(rows))
	for _, row := range rows {
		out = append(out, row.Hash)
	}
	return out, nil
}

func (s *GormStore) Append(ctx context.Context, tenantID, userID, hash, algorithm string, keep int) error {
	if keep <= 0 {
		return nil
	}
	bound, err := s.scoped(ctx, tenantID)
	if err != nil {
		return err
	}
	q, err := db.QueryTenant(bound, s.queries)
	if err != nil {
		return err
	}
	id, err := newID()
	if err != nil {
		return err
	}
	row := domain.PasswordHistory{
		ID: id, TenantID: tenantID, UserID: userID,
		Hash: hash, Algorithm: algorithm, CreatedAt: time.Now().UTC(),
	}
	if err := q.Create(&row).Error; err != nil {
		return err
	}
	var ids []string
	if err := q.Model(&domain.PasswordHistory{}).
		Where("user_id = ?", userID).
		Order("created_at DESC, id DESC").
		Limit(1000).Offset(keep).Pluck("id", &ids).Error; err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	return q.Where("id IN ?", ids).Delete(&domain.PasswordHistory{}).Error
}

func newID() (string, error) {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("passwordhistory: generate id: %w", err)
	}
	return fmt.Sprintf("ph_%x", buf), nil
}

var (
	_ Store = (*GormStore)(nil)
)

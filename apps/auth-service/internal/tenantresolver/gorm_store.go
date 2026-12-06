package tenantresolver

import (
	"context"
	"errors"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

// GormStore 是生产 Lookup adapter。查询走 System seam：发现发生在租户上下文
// 建立之前，不能依赖一个尚未确定的租户句柄。
type GormStore struct{ store *db.Store }

func NewGormStore(store *db.Store) *GormStore {
	return &GormStore{store: store}
}

func (s *GormStore) Lookup(ctx context.Context, tenantDomain string) (TenantRef, error) {
	if s.store == nil {
		return TenantRef{}, errors.New("tenantresolver: nil db store")
	}
	spec, err := db.System("tenant-resolver-lookup")
	if err != nil {
		return TenantRef{}, err
	}
	handle, err := s.store.Query(ctx, spec)
	if err != nil {
		return TenantRef{}, err
	}
	var tenant domain.Tenant
	err = handle.Model(&domain.Tenant{}).
		Select("id", "status").
		Where("deleted_at IS NULL AND lower(domain) = ?", tenantDomain).
		First(&tenant).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return TenantRef{}, ErrNotFound
	}
	if err != nil {
		return TenantRef{}, err
	}
	return TenantRef{ID: tenant.ID, Status: tenant.Status}, nil
}

var _ Store = (*GormStore)(nil)

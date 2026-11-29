package tenantadmission

import (
	"context"
	"errors"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

// GormTenantSource 是生产 ConfigSource：复用 db.Store 直读 tenants 表。
// 它不含缓存、不含地域判定——那些属于 Service（deep module 的职责）。
// 查询经 db.System(...) seam：租户表是准入本身的依据，查询不能依赖
// 一个尚未准入的租户上下文；准入逻辑（地域/TTL/503）仍全部在 Service。
type GormTenantSource struct {
	store *db.Store
}

// NewGormTenantSource 构造生产数据源。store 不能为 nil。
func NewGormTenantSource(store *db.Store) *GormTenantSource {
	return &GormTenantSource{store: store}
}

// Load 读取租户的完整快照。租户不存在时返回 ErrNotFound，由 Service 映射为默认配置。
func (s *GormTenantSource) Load(ctx context.Context, tenantID string) (TenantSnapshot, error) {
	if tenantID == "" {
		return TenantSnapshot{}, ErrNotFound
	}
	if s.store == nil {
		return TenantSnapshot{}, errors.New("tenantadmission: nil db store")
	}
	spec, err := db.System("tenant-admission-load")
	if err != nil {
		return TenantSnapshot{}, err
	}
	handle, err := s.store.Query(ctx, spec)
	if err != nil {
		return TenantSnapshot{}, err
	}
	var tenant domain.Tenant
	if err := handle.Where("id = ? AND deleted_at IS NULL", tenantID).First(&tenant).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return TenantSnapshot{}, ErrNotFound
		}
		return TenantSnapshot{}, err
	}
	cfg, err := tenant.Config()
	if err != nil {
		return TenantSnapshot{}, err
	}
	return TenantSnapshot{Config: cfg, Region: tenant.Region, PolicyVersion: tenant.PolicyVersion}, nil
}

// LoadVersion 轻量查询 policy_version，供缓存命中时对账。
func (s *GormTenantSource) LoadVersion(ctx context.Context, tenantID string) (int64, error) {
	if tenantID == "" {
		return 0, ErrNotFound
	}
	if s.store == nil {
		return 0, errors.New("tenantadmission: nil db store")
	}
	spec, err := db.System("tenant-admission-version")
	if err != nil {
		return 0, err
	}
	handle, err := s.store.Query(ctx, spec)
	if err != nil {
		return 0, err
	}
	var version int64
	if err := handle.Model(&domain.Tenant{}).Where("id = ?", tenantID).
		Pluck("policy_version", &version).Error; err != nil {
		return 0, err
	}
	return version, nil
}

var _ ConfigSource = (*GormTenantSource)(nil)

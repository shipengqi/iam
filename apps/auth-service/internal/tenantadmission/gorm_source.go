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

// Load 读取租户的完整快照。不存在与软删除分别返回 ErrNotFound / ErrTenantDeleted；
// 生命周期状态随快照返回，由 Service 做唯一准入判定。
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
	// Unscoped 是必需的：软删除必须给出独立机器码，不能折叠成「不存在」。
	if err := handle.Unscoped().Where("id = ?", tenantID).First(&tenant).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return TenantSnapshot{}, ErrNotFound
		}
		return TenantSnapshot{}, err
	}
	if tenant.DeletedAt.Valid {
		return TenantSnapshot{}, ErrTenantDeleted
	}
	cfg, err := tenant.Config()
	if err != nil {
		return TenantSnapshot{}, err
	}
	return TenantSnapshot{
		Config: cfg, Region: tenant.Region, PolicyVersion: tenant.PolicyVersion, Status: tenant.Status,
	}, nil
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
	var tenant domain.Tenant
	if err := handle.Unscoped().Model(&domain.Tenant{}).
		Select("policy_version", "deleted_at").Where("id = ?", tenantID).First(&tenant).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return 0, ErrNotFound
		}
		return 0, err
	}
	if tenant.DeletedAt.Valid {
		return 0, ErrTenantDeleted
	}
	return tenant.PolicyVersion, nil
}

var _ ConfigSource = (*GormTenantSource)(nil)

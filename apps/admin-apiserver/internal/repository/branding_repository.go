package repository

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// BrandingRepository 持有每租户唯一一行品牌配置。
// interface 暴露的是「草稿写入 / 发布提升」两个语义动作，而不是 SQL；租户过滤由
// db.QueryTenant 统一注入，调用方不能传入 tenant_id 条件。
type BrandingRepository interface {
	Get(ctx context.Context, tenantID string) (*domain.TenantBranding, error)
	SaveDraft(ctx context.Context, tenantID, config string) error
	// Publish 把草稿提升为已发布版本。expectedVersion 是调用方读到的当前
	// 已发布代次；事务内已变化时返回 ErrVersionConflict，调用方必须重读。
	Publish(ctx context.Context, tenantID, config string, expectedVersion, version int, at time.Time) error
}

type GormBrandingRepository struct{ store *db.Store }

func NewGormBrandingRepository(store *db.Store) *GormBrandingRepository {
	return &GormBrandingRepository{store: store}
}

// Get 在尚无记录时返回带租户号的空行，让 service 可以统一处理首次编辑/发布。
func (r *GormBrandingRepository) Get(ctx context.Context, tenantID string) (*domain.TenantBranding, error) {
	scoped, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return nil, err
	}
	var row domain.TenantBranding
	if err := scoped.First(&row).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return &domain.TenantBranding{TenantID: tenantID, Version: 1}, nil
		}
		return nil, err
	}
	return &row, nil
}

// SaveDraft 以 tenant_id 唯一键原子写入草稿，并递增 draft_version。
// 已发布列完全不参与，草稿因此对公开端点不可见。
func (r *GormBrandingRepository) SaveDraft(ctx context.Context, tenantID, config string) error {
	scoped, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return err
	}
	row := domain.TenantBranding{
		ID: uuid.NewString(),
		TenantID: tenantID,
		// 新建行没有已发布配置，但 config_json 是 NOT NULL JSON 列：
		// 必须写入合法空对象，published_at 仍为 NULL，公开端点因此看不到它。
		ConfigJSON:   "{}",
		DraftJSON:    config,
		DraftVersion: 1,
	}
	return scoped.Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "tenant_id"}},
		DoUpdates: clause.Assignments(map[string]any{
			"draft_json": config,
			// 必须限定表名：PG 的 ON CONFLICT DO UPDATE 里裸列名会与 excluded 侧歧义；
			// MySQL 与 PG 均支持 table.col + 1，且绑定参数不依赖 PG 专有 excluded 别名。
			"draft_version": gorm.Expr("? + 1", clause.Column{Table: "tenant_brandings", Name: "draft_version"}),
		}),
	}).Create(&row).Error
}

// Publish 把草稿提升为已发布配置。仅接受已存在的行，避免凭空造出发布记录；
// WHERE 带期望代次，读到的行在写入前被其他发布改过时整条更新不命中，
// 由调用方重读后重试，而不是把旧代次算出的版本号覆盖上去（ADMIN-19）。
func (r *GormBrandingRepository) Publish(ctx context.Context, tenantID, config string, expectedVersion, version int, at time.Time) error {
	scoped, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return err
	}
	result := scoped.Model(&domain.TenantBranding{}).
		Where("tenant_id = ? AND version = ?", tenantID, expectedVersion).
		Updates(map[string]any{
			"config_json":  config,
			"version":      version,
			"published_at": at,
		})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		// 区分「行不存在」与「代次已变」：前者是调用方读错了租户，后者可重试。
		var count int64
		if err := scoped.Model(&domain.TenantBranding{}).Where("tenant_id = ?", tenantID).
			Count(&count).Error; err != nil {
			return err
		}
		if count == 0 {
			return ErrNotFound
		}
		return ErrVersionConflict
	}
	return nil
}

var _ BrandingRepository = (*GormBrandingRepository)(nil)

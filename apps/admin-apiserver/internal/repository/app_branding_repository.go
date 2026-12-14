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

// AppBrandingRepository 持有每应用唯一一行品牌覆盖。
// 租户过滤由 db.QueryTenant 注入；调用方不手写 tenant_id 条件。
type AppBrandingRepository interface {
	Get(ctx context.Context, tenantID, appID string) (*domain.AppBranding, error)
	SaveDraft(ctx context.Context, tenantID, appID, config string) error
	Publish(ctx context.Context, tenantID, appID, config string, expectedVersion, version int, at time.Time) error
}

type GormAppBrandingRepository struct{ store *db.Store }

func NewGormAppBrandingRepository(store *db.Store) *GormAppBrandingRepository {
	return &GormAppBrandingRepository{store: store}
}

// Get 在尚无记录时返回带租户/应用号的空行，让 service 统一处理首次编辑/发布。
func (r *GormAppBrandingRepository) Get(ctx context.Context, tenantID, appID string) (*domain.AppBranding, error) {
	scoped, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return nil, err
	}
	var row domain.AppBranding
	if err := scoped.Where("app_id = ?", appID).First(&row).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return &domain.AppBranding{TenantID: tenantID, AppID: appID, Version: 1}, nil
		}
		return nil, err
	}
	return &row, nil
}

// AppExists 是应用归属校验的唯一读取点：跨租户应用不可见，与不存在同义。
func (r *GormAppBrandingRepository) AppExists(ctx context.Context, tenantID, appID string) (bool, error) {
	scoped, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return false, err
	}
	var count int64
	if err := scoped.Model(&domain.App{}).Where("id = ?", appID).Count(&count).Error; err != nil {
		return false, err
	}
	return count > 0, nil
}

// VerifiedDomains 返回该应用已验证的公网主机名，供控制台标记图片域名。
func (r *GormAppBrandingRepository) VerifiedDomains(ctx context.Context, tenantID, appID string) ([]string, error) {
	scoped, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return nil, err
	}
	var rows []domain.AppVerifiedDomain
	if err := scoped.Where("app_id = ? AND status = ?", appID, "verified").
		Distinct("domain").Find(&rows).Error; err != nil {
		return nil, err
	}
	domains := make([]string, 0, len(rows))
	for _, row := range rows {
		domains = append(domains, row.Domain)
	}
	return domains, nil
}

// SaveDraft 以 (tenant_id, app_id) 唯一键原子写入草稿并递增 draft_version；
// 已发布列完全不参与，草稿因此对公开端点不可见。
func (r *GormAppBrandingRepository) SaveDraft(ctx context.Context, tenantID, appID, config string) error {
	scoped, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return err
	}
	row := domain.AppBranding{
		ID: uuid.NewString(), TenantID: tenantID, AppID: appID,
		// 新行没有已发布配置，但 config_json 是 NOT NULL JSON 列：
		// 写入合法空对象，published_at 仍为 NULL。
		ConfigJSON: "{}", DraftJSON: config, DraftVersion: 1,
	}
	return scoped.Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "tenant_id"}, {Name: "app_id"}},
		DoUpdates: clause.Assignments(map[string]any{
			"draft_json":    clause.Column{Table: "excluded", Name: "draft_json"},
			"draft_version": gorm.Expr("? + 1", clause.Column{Table: "app_brandings", Name: "draft_version"}),
		}),
	}).Create(&row).Error
}

// Publish 把草稿提升为已发布配置；只接受已存在的行，且只在期望代次仍成立时
// 写入：并发发布已经把代次推进时返回 ErrVersionConflict，调用方重读后重试。
func (r *GormAppBrandingRepository) Publish(
	ctx context.Context, tenantID, appID, config string, expectedVersion, version int, at time.Time,
) error {
	scoped, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return err
	}
	result := scoped.Model(&domain.AppBranding{}).
		Where("tenant_id = ? AND app_id = ? AND version = ?", tenantID, appID, expectedVersion).
		Updates(map[string]any{
			"config_json":  config,
			"version":      version,
			"published_at": at,
		})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		var count int64
		if err := scoped.Model(&domain.AppBranding{}).Where("app_id = ?", appID).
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

var _ AppBrandingRepository = (*GormAppBrandingRepository)(nil)

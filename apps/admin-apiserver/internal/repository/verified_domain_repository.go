package repository

import (
	"context"
	"errors"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// VerifiedDomainRepository 是域名验证状态的唯一租户级持久化 seam。
// 所有查询都必须经 db.QueryTenant 绑定租户；跨租户周期复验由 worker 的
// platform/domainverify.Sweeper 通过显式 db.System 持有。
type VerifiedDomainRepository interface {
	Get(ctx context.Context, appID, domain string) (*domain.AppVerifiedDomain, error)
	Save(ctx context.Context, row domain.AppVerifiedDomain) error
	// UsableHosts 返回可用于 audience 注册的主机名。verified 在有效期内可用，
	// expired 只在 7 天宽限期内可用；suspended 与新 pending 都不返回。
	UsableHosts(ctx context.Context, appID string, now time.Time) ([]string, error)
}

type GormVerifiedDomainRepository struct{ store *db.Store }

func NewGormVerifiedDomainRepository(store *db.Store) *GormVerifiedDomainRepository {
	return &GormVerifiedDomainRepository{store: store}
}

func (r *GormVerifiedDomainRepository) scoped(ctx context.Context) (*gorm.DB, error) {
	return db.QueryTenant(ctx, r.store)
}

func (r *GormVerifiedDomainRepository) Get(ctx context.Context, appID, name string) (*domain.AppVerifiedDomain, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var row domain.AppVerifiedDomain
	err = s.Where("app_id = ? AND domain = ?", appID, name).First(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &row, nil
}

// Save 用 (tenant_id, app_id, domain) 唯一键做 upsert：重复发起验证只轮换
// 挑战值并回到 pending，不会留下多行互相矛盾的状态。
func (r *GormVerifiedDomainRepository) Save(ctx context.Context, row domain.AppVerifiedDomain) error {
	s, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	row.TenantID = tenantOf(ctx, row.TenantID)
	row.UpdatedAt = time.Now().UTC()
	return s.Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "tenant_id"}, {Name: "app_id"}, {Name: "domain"}},
		DoUpdates: clause.AssignmentColumns([]string{
			"challenge", "status", "verified_at", "expires_at", "updated_at",
		}),
	}).Create(&row).Error
}

func (r *GormVerifiedDomainRepository) UsableHosts(ctx context.Context, appID string, now time.Time) ([]string, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	grace := now.Add(-7 * 24 * time.Hour)
	var rows []domain.AppVerifiedDomain
	err = s.Where("app_id = ? AND expires_at IS NOT NULL AND expires_at > ? AND status IN ?",
		appID, grace, []string{"verified", "expired"}).
		Distinct("domain").Find(&rows).Error
	if err != nil {
		return nil, err
	}
	hosts := make([]string, 0, len(rows))
	for _, row := range rows {
		hosts = append(hosts, row.Domain)
	}
	return hosts, nil
}

var _ VerifiedDomainRepository = (*GormVerifiedDomainRepository)(nil)

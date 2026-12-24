package repository

import (
	"context"
	"errors"
	"github.com/iam-platform/iam/packages/go/platform/uow"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

// GormTenantRepository 实现 TenantRepository。
// 租户管理操作的对象是 tenants 表本身，表内没有可用的 tenant_id 过滤维度，
// 因此统一经 System("tenant-management") 豁免；原因显式可审计，且仅限本平台级仓储。
type GormTenantRepository struct {
	store *db.Store
}

func NewGormTenantRepository(store *db.Store) *GormTenantRepository {
	return &GormTenantRepository{store: store}
}

// handle 返回平台级句柄：tenants 表是租户元数据本身，不能也不应带 tenant_id 条件。
func (r *GormTenantRepository) handle(ctx context.Context) (*gorm.DB, error) {
	spec, err := db.System("tenant-management")
	if err != nil {
		return nil, err
	}
	return r.store.Query(ctx, spec)
}

func (r *GormTenantRepository) Create(ctx context.Context, t *domain.Tenant) error {
	if t.Kind == domain.TenantPlatform {
		return errors.New("platform domain requires operator bootstrap")
	}
	t.Kind = domain.TenantBusiness
	// 创建租户与写入 UoW 审计/outbox 在同一事务内原子提交。
	return r.store.Within(ctx, nil, func(txCtx context.Context) error {
		handle, err := r.handle(txCtx)
		if err != nil {
			return err
		}
		if err := duplicateError(handle.Create(t).Error); err != nil {
			return err
		}
		bound, err := db.BindTenant(txCtx, t.ID)
		if err != nil {
			return err
		}
		return uow.New(r.store).Record(bound, "tenant.create", []string{t.ID}, func(context.Context) error {
			return nil
		})
	})
}

func (r *GormTenantRepository) GetByID(ctx context.Context, id string) (*domain.Tenant, error) {
	handle, err := r.handle(ctx)
	if err != nil {
		return nil, err
	}
	var t domain.Tenant
	err = handle.First(&t, "id = ?", id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &t, err
}

func (r *GormTenantRepository) GetByCode(ctx context.Context, code string) (*domain.Tenant, error) {
	handle, err := r.handle(ctx)
	if err != nil {
		return nil, err
	}
	var t domain.Tenant
	err = handle.First(&t, "code = ?", code).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &t, err
}

func (r *GormTenantRepository) List(ctx context.Context, offset, limit int) ([]domain.Tenant, error) {
	handle, err := r.handle(ctx)
	if err != nil {
		return nil, err
	}
	var list []domain.Tenant
	err = handle.Order("created_at DESC").Offset(offset).Limit(limit).Find(&list).Error
	return list, err
}

// Update 只写 domain.TenantColumns 声明的可变列（不含身份列与系统列）。
// 用字段级 Updates(map) 而非整体 Save：stale 实体不会改写身份列，零值（如清空 domain）
// 仍按调用方意图写入；不存在的主键不再被 Save upsert 成新租户。
// policy_version 刻意不在此列：版本是并发敏感的单调计数器，唯一写入点是
// Unit of Work 中的 SQL 原子递增；若在此处用 stale 实体的旧值写回，会把
// 并发策略变更已递增的版本写小，导致 auth 侧版本对账失效。
func (r *GormTenantRepository) Update(ctx context.Context, t *domain.Tenant) error {
	bound, err := db.BindTenant(ctx, t.ID)
	if err != nil {
		return err
	}
	version, err := uow.New(r.store).ChangeWhen(bound, "tenant.update", []string{t.ID}, func(ctx context.Context) (bool, error) {
		old, err := r.GetByID(ctx, t.ID)
		if err != nil {
			return false, err
		}
		if old.Kind != domain.TenantBusiness {
			return false, ErrNotFound
		}
		// 策略承载列由域层声明，仓储只负责把判据交给 UoW 的版本计数器。
		return domain.TenantPolicyChanged(*old, *t), r.update(ctx, t)
	})
	if err != nil {
		return err
	}
	t.PolicyVersion = version
	return nil
}
func (r *GormTenantRepository) update(ctx context.Context, t *domain.Tenant) error {
	handle, err := r.handle(ctx)
	if err != nil {
		return err
	}
	res := handle.Model(&domain.Tenant{}).
		Where("id = ? AND deleted_at IS NULL AND kind = ?", t.ID, domain.TenantBusiness).
		Updates(t.MutableColumns())
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		var count int64
		if err := handle.Model(&domain.Tenant{}).Where("id = ? AND deleted_at IS NULL", t.ID).Count(&count).Error; err != nil {
			return err
		}
		if count == 0 {
			return ErrNotFound
		}
	}
	return nil
}

func (r *GormTenantRepository) Delete(ctx context.Context, id string) error {
	bound, err := db.BindTenant(ctx, id)
	if err != nil {
		return err
	}
	return uow.New(r.store).Change(bound, "tenant.delete", []string{id}, func(ctx context.Context) error { return r.delete(ctx, id) })
}
func (r *GormTenantRepository) delete(ctx context.Context, id string) error {
	handle, err := r.handle(ctx)
	if err != nil {
		return err
	}
	res := handle.Where("kind = ?", domain.TenantBusiness).Delete(&domain.Tenant{}, "id = ?", id)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *GormTenantRepository) ExistsByCode(ctx context.Context, code string) (bool, error) {
	handle, err := r.handle(ctx)
	if err != nil {
		return false, err
	}
	var count int64
	err = handle.Model(&domain.Tenant{}).Where("code = ?", code).Count(&count).Error
	return count > 0, err
}

// ExistsByDomain 是域名唯一性的服务前置校验；数据库 partial/generated 唯一索引仍是最终防线。
func (r *GormTenantRepository) ExistsByDomain(ctx context.Context, tenantDomain string, excludeID string) (bool, error) {
	handle, err := r.handle(ctx)
	if err != nil {
		return false, err
	}
	query := handle.Model(&domain.Tenant{}).
		Where("deleted_at IS NULL AND lower(domain) = ?", tenantDomain)
	if excludeID != "" {
		query = query.Where("id <> ?", excludeID)
	}
	var count int64
	err = query.Count(&count).Error
	return count > 0, err
}

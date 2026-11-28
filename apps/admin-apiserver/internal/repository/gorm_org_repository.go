package repository

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"gorm.io/gorm"
)

// GormOrgRepository 实现 OrgRepository。
// 所有查询通过 Store.Scoped 注入 tenant_id；path 前缀用参数化 LIKE，禁止字符串拼接注入。
type GormOrgRepository struct {
	store *db.Store
	mq    mq.Queue // 可为 nil；租户变更时广播 policy_version 递增
}

func NewGormOrgRepository(store *db.Store, q mq.Queue) *GormOrgRepository {
	return &GormOrgRepository{store: store, mq: q}
}

func (r *GormOrgRepository) scoped(ctx context.Context) (*gorm.DB, error) {
	return r.store.Scoped(ctx)
}

func (r *GormOrgRepository) Create(ctx context.Context, org *domain.Org) error {
	s, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	return s.Create(org).Error
}

func (r *GormOrgRepository) GetByID(ctx context.Context, id string) (*domain.Org, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var o domain.Org
	err = s.First(&o, "id = ?", id).Error
	if isNotFound(err) {
		return nil, ErrNotFound
	}
	return &o, err
}

func (r *GormOrgRepository) GetByPath(ctx context.Context, path string) (*domain.Org, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var o domain.Org
	err = s.First(&o, "path = ?", path).Error
	if isNotFound(err) {
		return nil, ErrNotFound
	}
	return &o, err
}

func (r *GormOrgRepository) ListByTenant(ctx context.Context, offset, limit int) ([]domain.Org, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var list []domain.Org
	err = s.Order("path ASC").Offset(offset).Limit(limit).Find(&list).Error
	return list, err
}

func (r *GormOrgRepository) ListDescendants(ctx context.Context, path string) ([]domain.Org, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	prefix := strings.TrimSuffix(path, "/") + "/%"
	var list []domain.Org
	// path 前缀用参数绑定，用户可控的 path 不参与 SQL 拼接。
	// 与内存仓储保持一致：结果包含传入路径自身及其后代。
	err = s.Where("path = ? OR path LIKE ?", path, prefix).Order("path ASC").Find(&list).Error
	return list, err
}

func (r *GormOrgRepository) CountUsers(ctx context.Context, orgID string) (int64, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return 0, err
	}
	var count int64
	err = s.Model(&domain.UserOrg{}).Where("org_id = ?", orgID).Count(&count).Error
	return count, err
}

func (r *GormOrgRepository) CountChildren(ctx context.Context, path string) (int64, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return 0, err
	}
	prefix := strings.TrimSuffix(path, "/") + "/%"
	var count int64
	err = s.Model(&domain.Org{}).Where("path LIKE ?", prefix).Count(&count).Error
	return count, err
}

func (r *GormOrgRepository) Update(ctx context.Context, org *domain.Org) error {
	s, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	return s.Save(org).Error
}

func (r *GormOrgRepository) RewritePaths(ctx context.Context, oldPrefix, newPrefix string) error {
	s, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	// 用 SQL 表达式批量替换前缀：newPrefix + substring(path, len(oldPrefix)+1)
	// oldPrefix/newPrefix 由服务端从可信的 org.path 计算，且作为参数传入。
	expr := fmt.Sprintf("CONCAT(?, SUBSTRING(path FROM %d))", len(oldPrefix)+1)
	return s.Model(&domain.Org{}).
		Where("path = ? OR path LIKE ?", oldPrefix, strings.TrimSuffix(oldPrefix, "/")+"/%").
		Update("path", gorm.Expr(expr, newPrefix)).Error
}

func (r *GormOrgRepository) Delete(ctx context.Context, id string) error {
	s, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	return s.Delete(&domain.Org{}, "id = ?", id).Error
}

func (r *GormOrgRepository) ExistsByCode(ctx context.Context, code string) (bool, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return false, err
	}
	var count int64
	err = s.Model(&domain.Org{}).Where("code = ?", code).Count(&count).Error
	return count > 0, err
}

func isNotFound(err error) bool { return errors.Is(err, gorm.ErrRecordNotFound) }

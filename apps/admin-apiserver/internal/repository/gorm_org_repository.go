package repository

import (
	"context"
	"errors"
	"fmt"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"strings"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

// GormOrgRepository 实现 OrgRepository。
// 读写保留租户隔离；写操作同事务提交数据、版本与 outbox。
type GormOrgRepository struct {
	store *db.Store
}

func NewGormOrgRepository(store *db.Store) *GormOrgRepository {
	return &GormOrgRepository{store: store}
}

func (r *GormOrgRepository) scoped(ctx context.Context) (*gorm.DB, error) {
	return db.QueryTenant(ctx, r.store)
}

func (r *GormOrgRepository) Create(ctx context.Context, org *domain.Org) error {
	if _, err := tenantForDeclared(ctx, org.TenantID); err != nil {
		return err
	}
	return uow.New(r.store).Change(ctx, "gorm_org_repository.Create", []string{org.ID}, func(ctx context.Context) error {
		s, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		if err := s.Create(org).Error; err != nil {
			return err
		}
		return nil

	})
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

func (r *GormOrgRepository) ListByTenant(ctx context.Context, q string, offset, limit int) ([]domain.Org, error) {
	return r.ListScoped(ctx, datascope.Scope{TenantWide: true}, q, offset, limit)
}

func (r *GormOrgRepository) ListScoped(ctx context.Context, scope datascope.Scope, q string, offset, limit int) ([]domain.Org, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	s, err = datascope.ScopePredicate(s, scope, "orgs.id", "")
	if err != nil {
		if errors.Is(err, datascope.ErrNoRows) {
			return []domain.Org{}, nil
		}
		return nil, err
	}
	if q = strings.TrimSpace(q); q != "" {
		like := likePattern(q)
		s = s.Where(`name LIKE ? ESCAPE '\' OR code LIKE ? ESCAPE '\'`, like, like)
	}
	var list []domain.Org
	err = s.Order("path ASC").Offset(offset).Limit(limit).Find(&list).Error
	return list, err
}

// escapeOrgLike 把 LIKE 通配符按字面量转义。
// 组织 path 由 `org_...` 形式的 ID 拼成，`_` 不转义会被当作单字符通配符，
// 子树前缀查询会命中兄弟路径（ADMIN-16）。
func escapeOrgLike(value string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(value)
}

// orgSubtreePrefix 返回组织子树的 LIKE 前缀模式：字面量前缀 + 单层分隔符 + 任意后缀。
func orgSubtreePrefix(path string) string {
	return escapeOrgLike(strings.TrimSuffix(path, "/")) + "/%"
}

// orgDescendantWhere 只匹配后代、不含自身，保持 CountChildren 的既有语义。
func orgDescendantWhere(q *gorm.DB, path string) *gorm.DB {
	return q.Where(`path LIKE ? ESCAPE '\'`, orgSubtreePrefix(path))
}

// orgSubtreeWhere 是组织子树前缀查询的唯一谓词，显式声明 ESCAPE '\'，
// 避免依赖数据库默认转义字符（PostgreSQL / MySQL 默认值不同）。
func orgSubtreeWhere(q *gorm.DB, path string) *gorm.DB {
	return q.Where(`path = ? OR path LIKE ? ESCAPE '\'`, path, orgSubtreePrefix(path))
}

func (r *GormOrgRepository) ListDescendants(ctx context.Context, path string) ([]domain.Org, error) {
	return r.ListDescendantsScoped(ctx, datascope.Scope{TenantWide: true}, path)
}

func (r *GormOrgRepository) ListDescendantsScoped(ctx context.Context, scope datascope.Scope, path string) ([]domain.Org, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	s, err = datascope.ScopePredicate(s, scope, "orgs.id", "")
	if err != nil {
		if errors.Is(err, datascope.ErrNoRows) {
			return []domain.Org{}, nil
		}
		return nil, err
	}
	var list []domain.Org
	// path 前缀用参数绑定，用户可控的 path 不参与 SQL 拼接。
	// 与内存仓储保持一致：结果包含传入路径自身及其获准后代。
	err = orgSubtreeWhere(s, path).Order("path ASC").Find(&list).Error
	return list, err
}

func (r *GormOrgRepository) CountUsers(ctx context.Context, orgID string) (int64, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return 0, err
	}
	var count int64
	err = s.Model(&domain.UserOrg{}).Where("org_id = ? AND ended_at IS NULL", orgID).Count(&count).Error
	return count, err
}

func (r *GormOrgRepository) CountChildren(ctx context.Context, path string) (int64, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return 0, err
	}
	var count int64
	err = orgDescendantWhere(s.Model(&domain.Org{}), path).Count(&count).Error
	return count, err
}

// Update 只写组织可变列（parent_id / path 由 Move 修改），并限定 id 与软删状态。
// orgs 表无 version 列，用字段级 Updates(map) 取代整体 Save：
// stale 实体不会改写 id / tenant_id / created_at，也不会因主键缺失被 upsert 出新节点。
func (r *GormOrgRepository) Update(ctx context.Context, org *domain.Org) error {
	if _, err := tenantForDeclared(ctx, org.TenantID); err != nil {
		return err
	}
	return uow.New(r.store).Change(ctx, "gorm_org_repository.Update", []string{org.ID}, func(ctx context.Context) error {
		s, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		// Updates(map) 不触发实体的 BeforeUpdate hook，显式规范化 jsonb 列。
		res := s.Model(&domain.Org{}).
			Where("id = ? AND deleted_at IS NULL", org.ID).
			Updates(map[string]any{
				"mfa_policy": domain.NormalizeOrgMFAPolicy(org.MFAPolicy),
				"parent_id":  org.ParentID,
				"path":       org.Path,
				"name":       org.Name,
				"code":       org.Code,
				"sort_order": org.SortOrder,
				"status":     org.Status,
				"updated_at": org.UpdatedAt,
			})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			var count int64
			if err := s.Model(&domain.Org{}).Where("id = ? AND deleted_at IS NULL", org.ID).Count(&count).Error; err != nil {
				return err
			}
			if count == 0 {
				return ErrNotFound
			}
		}
		// 组织树变化影响 RBAC 作用域继承。
		return nil

	})
}

func (r *GormOrgRepository) RewritePaths(ctx context.Context, oldPrefix, newPrefix string) error {
	return uow.New(r.store).Change(ctx, "gorm_org_repository.RewritePaths", []string{oldPrefix, newPrefix}, func(ctx context.Context) error {
		s, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		// 用 SQL 表达式批量替换前缀：newPrefix + substring(path, len(oldPrefix)+1)
		// oldPrefix/newPrefix 由服务端从可信的 org.path 计算，且作为参数传入。
		expr := fmt.Sprintf("CONCAT(?, SUBSTRING(path, %d))", len(oldPrefix)+1)
		if s.Dialector.Name() == "postgres" {
			expr = fmt.Sprintf("CONCAT(CAST(? AS TEXT), SUBSTRING(path FROM %d))", len(oldPrefix)+1)
		}
		if err := orgSubtreeWhere(s.Model(&domain.Org{}), oldPrefix).
			Update("path", gorm.Expr(expr, newPrefix)).Error; err != nil {
			return err
		}
		return nil

	})
}

func (r *GormOrgRepository) Delete(ctx context.Context, id string) error {
	return uow.New(r.store).Change(ctx, "gorm_org_repository.Delete", []string{id}, func(ctx context.Context) error {
		s, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		if err := s.Delete(&domain.Org{}, "id = ?", id).Error; err != nil {
			return err
		}
		return nil

	})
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

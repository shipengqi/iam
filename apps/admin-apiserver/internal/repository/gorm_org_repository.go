package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/policychange"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"gorm.io/gorm"
)

// GormOrgRepository 实现 OrgRepository。
// 所有查询通过 Store.Scoped 注入 tenant_id；path 前缀用参数化 LIKE，禁止字符串拼接注入。
type GormOrgRepository struct {
	store        *db.Store
	mq           mq.Queue // 可为 nil；策略变更广播（未注入 policyChange 时的兜底）
	policyChange *policychange.Service
}

// SetPolicyChange 注入策略变更编排（递增 version + 发带真实 version 的 MQ）。
// 生产装配必注入；测试可不注入以保持原替身行为。
func (r *GormOrgRepository) SetPolicyChange(svc *policychange.Service) { r.policyChange = svc }

func NewGormOrgRepository(store *db.Store, q mq.Queue) *GormOrgRepository {
	return &GormOrgRepository{store: store, mq: q}
}

func (r *GormOrgRepository) scoped(ctx context.Context) (*gorm.DB, error) {
	return db.QueryTenant(ctx, r.store)
}

func (r *GormOrgRepository) Create(ctx context.Context, org *domain.Org) error {
	if _, err := tenantForDeclared(ctx, org.TenantID); err != nil {
		return err
	}
	s, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	if err := s.Create(org).Error; err != nil {
		return err
	}
	r.publishPolicyChanged(ctx, org.TenantID, org.ID)
	return nil
}

// publishPolicyChanged 组织树变化会影响 RBAC 作用域继承：递增 policy_version
// 并广播带真实 version 的失效事件。未注入编排时退回旧 MQ 广播（version=1），
// 仅用于未装配的生产之外的场景。
func (r *GormOrgRepository) publishPolicyChanged(ctx context.Context, tenantID string, affected ...string) {
	if r == nil || tenantID == "" {
		return
	}
	if r.policyChange != nil {
		if _, err := r.policyChange.Bump(ctx, tenantID, affected...); err != nil {
			slog.Warn("bump org policy version failed", "error", err, "tenant", tenantID)
		}
		return
	}
	if r.mq == nil {
		return
	}
	payload, err := json.Marshal(mq.PolicyChangedPayload{
		TenantID: tenantID, Version: 1, Affected: affected, Reload: true,
	})
	if err != nil {
		return
	}
	if err := r.mq.Publish(ctx, "policy", mq.Event{
		Type: mq.EventPolicyChanged, TenantID: tenantID, Payload: payload,
	}); err != nil {
		slog.Warn("publish org policy changed failed", "error", err, "tenant", tenantID)
	}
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
	err = s.Model(&domain.UserOrg{}).Where("org_id = ? AND ended_at IS NULL", orgID).Count(&count).Error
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

// Update 只写组织可变列（parent_id / path 由 Move 修改），并限定 id 与软删状态。
// orgs 表无 version 列，用字段级 Updates(map) 取代整体 Save：
// stale 实体不会改写 id / tenant_id / created_at，也不会因主键缺失被 upsert 出新节点。
func (r *GormOrgRepository) Update(ctx context.Context, org *domain.Org) error {
	if _, err := tenantForDeclared(ctx, org.TenantID); err != nil {
		return err
	}
	s, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	res := s.Model(&domain.Org{}).
		Where("id = ? AND deleted_at IS NULL", org.ID).
		Updates(map[string]any{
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
	r.publishPolicyChanged(ctx, org.TenantID, org.ID)
	return nil
}

func (r *GormOrgRepository) RewritePaths(ctx context.Context, oldPrefix, newPrefix string) error {
	s, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	// 用 SQL 表达式批量替换前缀：newPrefix + substring(path, len(oldPrefix)+1)
	// oldPrefix/newPrefix 由服务端从可信的 org.path 计算，且作为参数传入。
	expr := fmt.Sprintf("CONCAT(?, SUBSTRING(path FROM %d))", len(oldPrefix)+1)
	if err := s.Model(&domain.Org{}).
		Where("path = ? OR path LIKE ?", oldPrefix, strings.TrimSuffix(oldPrefix, "/")+"/%").
		Update("path", gorm.Expr(expr, newPrefix)).Error; err != nil {
		return err
	}
	if tenantID, err := db.ResolveTenant(ctx); err == nil {
		r.publishPolicyChanged(ctx, tenantID)
	}
	return nil
}

func (r *GormOrgRepository) Delete(ctx context.Context, id string) error {
	s, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	if err := s.Delete(&domain.Org{}, "id = ?", id).Error; err != nil {
		return err
	}
	if tenantID, err := db.ResolveTenant(ctx); err == nil {
		r.publishPolicyChanged(ctx, tenantID, id)
	}
	return nil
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

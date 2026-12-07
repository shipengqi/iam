package repository

import (
	"context"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/db"
)

// PendingCount 是一类待办的原始事实：行数与最早一行的发生时刻。
// 无行时 Count=0、EarliestAt 为零值；是否展示、如何排序由 PendingService 决定。
type PendingCount struct {
	Count      int64
	EarliestAt time.Time
}

// PendingRepository 只回答「这张租户表的 pending 行有多少、最早是哪一条」。
// 租户只来自 ctx：方法不接收 tenantID，调用方无法覆盖已认证上下文。
// 它不知道 kind 词表、空值策略与排序——那些属于 PendingService 的语义。
type PendingRepository interface {
	CountDeletionRequests(ctx context.Context) (PendingCount, error)
	CountUnconfirmedAuthenticators(ctx context.Context) (PendingCount, error)
}

// GormPendingRepository 是共享库里两张既有生命周期表的只读计数适配器。
// 这些表没有 admin 侧领域实体：本模块只需要计数事实，不把它们提升为领域对象。
type GormPendingRepository struct {
	store *db.Store
}

func NewGormPendingRepository(store *db.Store) *GormPendingRepository {
	return &GormPendingRepository{store: store}
}

var _ PendingRepository = (*GormPendingRepository)(nil)

func (r *GormPendingRepository) CountDeletionRequests(ctx context.Context) (PendingCount, error) {
	// db.QueryTenant 注入 tenant_id 条件；MIN 在无行时为 NULL，用指针承接。
	handle, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return PendingCount{}, err
	}
	var row struct {
		Count    int64      `gorm:"column:pending_count"`
		Earliest *time.Time `gorm:"column:earliest_at"`
	}
	if err := handle.Table("deletion_requests").
		Select("COUNT(*) AS pending_count, MIN(requested_at) AS earliest_at").
		Where("status = ?", "pending").
		Scan(&row).Error; err != nil {
		return PendingCount{}, err
	}
	return pendingCount(row.Count, row.Earliest), nil
}

func (r *GormPendingRepository) CountUnconfirmedAuthenticators(ctx context.Context) (PendingCount, error) {
	handle, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return PendingCount{}, err
	}
	var row struct {
		Count    int64      `gorm:"column:pending_count"`
		Earliest *time.Time `gorm:"column:earliest_at"`
	}
	// status='pending' 的约束已保证 confirmed_at / revoked_at 均为 NULL。
	if err := handle.Table("authenticators").
		Select("COUNT(*) AS pending_count, MIN(created_at) AS earliest_at").
		Where("status = ?", "pending").
		Scan(&row).Error; err != nil {
		return PendingCount{}, err
	}
	return pendingCount(row.Count, row.Earliest), nil
}

func pendingCount(count int64, earliest *time.Time) PendingCount {
	result := PendingCount{Count: count}
	if earliest != nil {
		result.EarliestAt = earliest.UTC()
	}
	return result
}

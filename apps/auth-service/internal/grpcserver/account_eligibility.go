package grpcserver

import (
	"context"
	"database/sql"
	"errors"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

// GormAccountEligibility 是 AccountEligibilityReader 的 SQL adapter：
// 它只投影 status/deleted_at 两列，再由 domain 的窄谓词得出结论。
// 不加载完整 User，不查成员关系或角色（ADR-0001）。
type GormAccountEligibility struct {
	store *db.Store
}

func NewGormAccountEligibility(store *db.Store) *GormAccountEligibility {
	return &GormAccountEligibility{store: store}
}

var _ domain.AccountEligibilityReader = (*GormAccountEligibility)(nil)

type eligibilityRow struct {
	ID        string       `gorm:"column:id"`
	Status    string       `gorm:"column:status"`
	DeletedAt sql.NullTime `gorm:"column:deleted_at"`
}

func (e eligibilityRow) eligible() bool {
	return domain.AccountEligibility{Status: e.Status, Deleted: e.DeletedAt.Valid}.Eligible()
}

func (e *GormAccountEligibility) scoped(ctx context.Context, tenantID string) (*gorm.DB, error) {
	if e == nil || e.store == nil || tenantID == "" {
		return nil, errors.New("grpcserver: eligibility store not configured")
	}
	tenantCtx, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return db.QueryTenant(tenantCtx, e.store)
}

func (e *GormAccountEligibility) Eligible(ctx context.Context, tenantID, userID string) (bool, error) {
	if userID == "" {
		return false, nil
	}
	scoped, err := e.scoped(ctx, tenantID)
	if err != nil {
		return false, err
	}
	var row eligibilityRow
	err = scoped.Model(&domain.User{}).Unscoped().
		Select("id, status, deleted_at").Where("id = ?", userID).Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return row.eligible(), nil
}

func (e *GormAccountEligibility) EligibleBatch(ctx context.Context, tenantID string, userIDs []string) (map[string]bool, error) {
	result := make(map[string]bool, len(userIDs))
	for _, id := range userIDs {
		result[id] = false
	}
	if len(userIDs) == 0 {
		return result, nil
	}
	scoped, err := e.scoped(ctx, tenantID)
	if err != nil {
		return result, err
	}
	var rows []eligibilityRow
	if err := scoped.Model(&domain.User{}).Unscoped().
		Select("id, status, deleted_at").Where("id IN ?", userIDs).Find(&rows).Error; err != nil {
		return result, err
	}
	for _, row := range rows {
		if row.eligible() {
			result[row.ID] = true
		}
	}
	return result, nil
}

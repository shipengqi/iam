package domain

import (
	"time"

	"gorm.io/gorm"
)

// ABACPolicy 是基于属性的授权策略。ConditionJSON 保存 rbac.Condition 条件树的 JSON。
// Effect 为 allow / deny，显式 deny 优先于任何 allow（含 RBAC 放行）。
type ABACPolicy struct {
	ID            string         `json:"id" gorm:"primaryKey;size:64"`
	TenantID      string         `json:"tenant_id" gorm:"size:36;index:idx_abac_policies_tenant,priority:1"`
	Name          string         `json:"name" gorm:"size:255"`
	Effect        string         `json:"effect" gorm:"size:10"`
	Resource      string         `json:"resource" gorm:"size:255"`
	Action        string         `json:"action" gorm:"size:64"`
	ConditionJSON string         `json:"condition_json" gorm:"column:condition_json"`
	Priority      int            `json:"priority"`
	Enabled       bool           `json:"enabled"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
	DeletedAt     gorm.DeletedAt `json:"deleted_at" gorm:"index"`
}

func (ABACPolicy) TableName() string { return "abac_policies" }

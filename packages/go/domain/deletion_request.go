package domain

import "time"

// DeletionRequest 记录账号删除的保留期与执行状态。用户被软删后仍保留一行
// 请求作为审计事实；到期硬删业务数据后请求状态改为 purged，历史不抹除。
type DeletionRequest struct {
	ID          string     `gorm:"column:id;primaryKey;size:64" json:"id"`
	TenantID    string     `gorm:"column:tenant_id;size:36;not null;index" json:"tenant_id"`
	UserID      string     `gorm:"column:user_id;size:36;not null;index" json:"user_id"`
	RequestedAt time.Time  `gorm:"column:requested_at;not null" json:"requested_at"`
	RetainUntil time.Time  `gorm:"column:retain_until;not null;index" json:"retain_until"`
	Status      string     `gorm:"column:status;size:16;not null" json:"status"`
	CompletedAt *time.Time `gorm:"column:completed_at" json:"completed_at,omitempty"`
}

func (DeletionRequest) TableName() string { return "deletion_requests" }

package domain

import (
	"time"

	"gorm.io/gorm"
)

// SCIMUserExt 保存 SCIM 专属的用户元数据。
// 用户身份属性仍以 users 表为真相源，这里只放 externalId 与并发控制版本。
type SCIMUserExt struct {
	TenantID   string         `json:"tenant_id" gorm:"primaryKey;size:36"`
	UserID     string         `json:"user_id" gorm:"primaryKey;size:36"`
	ExternalID *string        `json:"external_id" gorm:"size:255;uniqueIndex:idx_scim_user_ext_external,priority:2"`
	CreatedAt  time.Time      `json:"created_at"`
	UpdatedAt  time.Time      `json:"updated_at"`
	DeletedAt  gorm.DeletedAt `json:"deleted_at" gorm:"index"`
}

func (SCIMUserExt) TableName() string { return "scim_user_ext" }

// SCIMGroup 是独立于组织树的 SCIM Group 资源。
// 旧的 Group → orgs 映射仅作为兼容路径保留，不再作为 SCIM 的真相源。
type SCIMGroup struct {
	ID          string         `json:"id" gorm:"primaryKey;size:36"`
	TenantID    string         `json:"tenant_id" gorm:"size:36;index:idx_scim_group_tenant"`
	ExternalID  *string        `json:"external_id" gorm:"size:255;uniqueIndex:idx_scim_group_external,priority:2"`
	DisplayName string         `json:"display_name" gorm:"size:255"`
	Version     int64          `json:"version" gorm:"default:1"`
	CreatedAt   time.Time      `json:"created_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
	DeletedAt   gorm.DeletedAt `json:"deleted_at" gorm:"index"`
}

func (SCIMGroup) TableName() string { return "scim_groups" }

// SCIMGroupMember 是 Group 的成员关系，MemberType 为 User 或 Group，
// 其中 Group 允许嵌套组。
type SCIMGroupMember struct {
	TenantID   string    `json:"tenant_id" gorm:"primaryKey;size:36"`
	GroupID    string    `json:"group_id" gorm:"primaryKey;size:36"`
	MemberID   string    `json:"member_id" gorm:"primaryKey;size:36"`
	MemberType string    `json:"member_type" gorm:"primaryKey;size:16"`
	CreatedAt  time.Time `json:"created_at"`
}

func (SCIMGroupMember) TableName() string { return "scim_group_members" }

package domain

import "time"

// PasswordHistory 保存改密前的哈希指纹，用于阻止最近 N 次密码重用。
// 只存哈希，不存明文；算法字段来自哈希前缀，便于后续按算法校验。
type PasswordHistory struct {
	ID        string    `gorm:"column:id;primaryKey;size:64" json:"id"`
	TenantID  string    `gorm:"column:tenant_id;size:36;not null;index" json:"tenant_id"`
	UserID    string    `gorm:"column:user_id;size:36;not null;index" json:"user_id"`
	Hash      string    `gorm:"column:hash;type:text;not null" json:"hash"`
	Algorithm string    `gorm:"column:algorithm;size:32;not null" json:"algorithm"`
	CreatedAt time.Time `gorm:"column:created_at;not null" json:"created_at"`
}

func (PasswordHistory) TableName() string { return "password_history" }

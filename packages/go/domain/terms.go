package domain

import "time"

// TermsKind 区分服务条款与隐私政策。
const (
	TermsKindTerms   = "terms"
	TermsKindPrivacy = "privacy"
)

// TermsVersion 是一份已发布的条款版本。ContentHash 由发布方计算，
// 用来发现内容被篡改；EffectiveAt 之前版本不进入强制同意集合。
type TermsVersion struct {
	ID          string    `gorm:"column:id;primaryKey;size:64" json:"id"`
	TenantID    string    `gorm:"column:tenant_id;size:36;not null;index" json:"tenant_id"`
	Kind        string    `gorm:"column:kind;size:16;not null" json:"kind"`
	Version     string    `gorm:"column:version;size:32;not null" json:"version"`
	Content     string    `gorm:"column:content;type:text;not null" json:"content"`
	ContentHash string    `gorm:"column:content_hash;size:64;not null" json:"content_hash"`
	EffectiveAt time.Time `gorm:"column:effective_at;not null" json:"effective_at"`
	CreatedAt   time.Time `gorm:"column:created_at;not null" json:"created_at"`
}

func (TermsVersion) TableName() string { return "terms_versions" }

// UserTermsAcceptance 记录用户对某一版本的同意事实。IP/UA 只作审计证据，
// 不参与授权；可信 IP 依赖部署层的 TRUSTED_PROXIES 配置。
type UserTermsAcceptance struct {
	ID        string    `gorm:"column:id;primaryKey;size:64" json:"id"`
	TenantID  string    `gorm:"column:tenant_id;size:36;not null;index" json:"tenant_id"`
	UserID    string    `gorm:"column:user_id;size:36;not null;index" json:"user_id"`
	VersionID string    `gorm:"column:version_id;size:64;not null;index" json:"version_id"`
	IP        string    `gorm:"column:ip;size:64" json:"ip"`
	UserAgent string    `gorm:"column:user_agent;size:512" json:"user_agent"`
	AcceptedAt time.Time `gorm:"column:accepted_at;not null" json:"accepted_at"`
}

func (UserTermsAcceptance) TableName() string { return "user_terms_acceptances" }

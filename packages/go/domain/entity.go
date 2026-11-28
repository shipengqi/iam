package domain

import "time"

// Tenant 是一个隔离边界：拥有独立的组织树、用户池、应用与品牌配置。
type Tenant struct {
	ID             string     `json:"id" gorm:"primaryKey;size:36"`
	Code           string     `json:"code" gorm:"size:64;uniqueIndex"`
	Name           string     `json:"name" gorm:"size:255"`
	Status         string     `json:"status" gorm:"size:20;default:active"`
	Domain         string     `json:"domain" gorm:"size:255"`
	StorageMode    string     `json:"storage_mode" gorm:"size:20;default:shared"`
	AuthPolicy     string     `json:"auth_policy" gorm:"type:jsonb"`
	PasswordPolicy string     `json:"password_policy" gorm:"type:jsonb"`
	LoginPolicy    string     `json:"login_policy" gorm:"type:jsonb"`
	PolicyVersion  int64      `json:"policy_version" gorm:"default:1"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
	DeletedAt      *time.Time `json:"deleted_at" gorm:"index"`

	Branding *TenantBranding `json:"branding,omitempty" gorm:"-"`
}

// Org 组织节点，Path 为物化路径（如 /rootID/childID），用于子树查询与权限继承。
type Org struct {
	ID        string     `json:"id" gorm:"primaryKey;size:36"`
	TenantID  string     `json:"tenant_id" gorm:"size:36;index:idx_orgs_tenant"`
	ParentID  string     `json:"parent_id" gorm:"size:36;index"`
	Path      string     `json:"path" gorm:"size:512;index:idx_orgs_tenant_path,priority:2"`
	Name      string     `json:"name" gorm:"size:255"`
	Code      string     `json:"code" gorm:"size:64;uniqueIndex:idx_orgs_tenant_code,priority:2"`
	SortOrder int        `json:"sort_order"`
	Status    string     `json:"status" gorm:"size:20;default:active"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
	DeletedAt *time.Time `json:"deleted_at" gorm:"index"`
}

// User 用户。手机号与邮箱为双主标识，租户内各自唯一。
type User struct {
	ID           string     `json:"id" gorm:"primaryKey;size:36"`
	TenantID     string     `json:"tenant_id" gorm:"size:36;index:idx_users_tenant"`
	Username     string     `json:"username" gorm:"size:64;uniqueIndex:idx_users_username,priority:2"`
	Phone        string     `json:"phone" gorm:"size:32;uniqueIndex:idx_users_phone,priority:2"`
	Email        string     `json:"email" gorm:"size:255;uniqueIndex:idx_users_email,priority:2"`
	PasswordHash string     `json:"-" gorm:"size:255"`
	DisplayName  string     `json:"display_name" gorm:"size:255"`
	AvatarURL    string     `json:"avatar_url" gorm:"size:512"`
	Status       string     `json:"status" gorm:"size:20;default:active"`
	MFAEnabled   bool       `json:"mfa_enabled"`
	FailedCount  int        `json:"-" gorm:"default:0"`
	LockedUntil  *time.Time `json:"-"`
	LastLoginAt  *time.Time `json:"last_login_at"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	DeletedAt    *time.Time `json:"deleted_at" gorm:"index"`
}

// UserOrg 用户与组织的多对多关系，IsPrimary 标记主部门。
type UserOrg struct {
	TenantID  string    `json:"tenant_id" gorm:"primaryKey;size:36"`
	UserID    string    `json:"user_id" gorm:"primaryKey;size:36"`
	OrgID     string    `json:"org_id" gorm:"primaryKey;size:36"`
	IsPrimary bool      `json:"is_primary"`
	CreatedAt time.Time `json:"created_at"`
}

// Role 角色，OrgID 为空表示租户级角色，否则为组织级角色。
type Role struct {
	ID          string     `json:"id" gorm:"primaryKey;size:36"`
	TenantID    string     `json:"tenant_id" gorm:"size:36;index:idx_roles_tenant"`
	OrgID       string     `json:"org_id" gorm:"size:36"`
	Code        string     `json:"code" gorm:"size:64;uniqueIndex:idx_roles_code,priority:2"`
	Name        string     `json:"name" gorm:"size:255"`
	Description string     `json:"description" gorm:"size:512"`
	ParentID    string     `json:"parent_id" gorm:"size:36"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	DeletedAt   *time.Time `json:"deleted_at" gorm:"index"`
}

// Permission 权限点。
type Permission struct {
	ID          string    `json:"id" gorm:"primaryKey;size:36"`
	TenantID    string    `json:"tenant_id" gorm:"size:36;index:idx_permissions_tenant"`
	Code        string    `json:"code" gorm:"size:64;uniqueIndex:idx_permissions_code,priority:2"`
	Resource    string    `json:"resource" gorm:"size:255"`
	Action      string    `json:"action" gorm:"size:64"`
	Description string    `json:"description" gorm:"size:512"`
	CreatedAt   time.Time `json:"created_at"`
}

// RoleBinding 用户-角色绑定，OrgID + Inherit 决定组织范围与是否向子组织继承。
type RoleBinding struct {
	ID        string    `json:"id" gorm:"primaryKey;size:36"`
	TenantID  string    `json:"tenant_id" gorm:"size:36;index:idx_role_bindings_tenant"`
	OrgID     string    `json:"org_id" gorm:"size:36"`
	UserID    string    `json:"user_id" gorm:"size:36;index:idx_role_bindings_user,priority:2"`
	RoleID    string    `json:"role_id" gorm:"size:36"`
	Inherit   bool      `json:"inherit"`
	CreatedAt time.Time `json:"created_at"`
}

// App 已注册的应用（OIDC Client）。
type App struct {
	ID             string    `json:"id" gorm:"primaryKey;size:36"`
	TenantID       string    `json:"tenant_id" gorm:"size:36;index:idx_apps_tenant"`
	ClientID       string    `json:"client_id" gorm:"size:128;uniqueIndex:idx_apps_client,priority:2"`
	SecretHash     string    `json:"-" gorm:"size:255"`
	Name           string    `json:"name" gorm:"size:255"`
	RedirectURIs   string    `json:"redirect_uris" gorm:"type:jsonb"`
	GrantTypes     string    `json:"grant_types" gorm:"type:jsonb"`
	AllowedOrigins string    `json:"allowed_origins" gorm:"type:jsonb"`
	Status         string    `json:"status" gorm:"size:20;default:active"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// TenantBranding 品牌白标配置（产品名、组织名、Logo、主题色、背景、copyright）。
type TenantBranding struct {
	ID          string     `json:"id" gorm:"primaryKey;size:36"`
	TenantID    string     `json:"tenant_id" gorm:"size:36;uniqueIndex"`
	ConfigJSON  string     `json:"config_json" gorm:"type:jsonb"`
	Version     int        `json:"version" gorm:"default:1"`
	PublishedAt *time.Time `json:"published_at"`
	CreatedAt   time.Time  `json:"created_at"`
}

// Identity 联邦身份绑定（预留 SAML/CAS/LDAP/社交登录）。
type Identity struct {
	ID         string    `json:"id" gorm:"primaryKey;size:36"`
	TenantID   string    `json:"tenant_id" gorm:"size:36;index:idx_identities_tenant"`
	UserID     string    `json:"user_id" gorm:"size:36"`
	Provider   string    `json:"provider" gorm:"size:64;uniqueIndex:idx_identities_provider,priority:2"`
	ExternalID string    `json:"external_id" gorm:"size:255;uniqueIndex:idx_identities_provider,priority:3"`
	Metadata   string    `json:"metadata" gorm:"type:jsonb"`
	CreatedAt  time.Time `json:"created_at"`
}

// AuditLog 审计日志，Hash 为哈希链节点，防止篡改。
type AuditLog struct {
	ID        int64     `json:"id" gorm:"primaryKey;autoIncrement"`
	TenantID  string    `json:"tenant_id" gorm:"size:36;index:idx_audit_tenant,priority:2;uniqueIndex:idx_audit_event,priority:1"`
	EventID   string    `json:"event_id" gorm:"size:64;uniqueIndex:idx_audit_event,priority:2"`
	ActorID   string    `json:"actor_id" gorm:"size:36"`
	ActorType string    `json:"actor_type" gorm:"size:20"`
	Action    string    `json:"action" gorm:"size:128"`
	Target    string    `json:"target" gorm:"size:255"`
	IP        string    `json:"ip" gorm:"size:64"`
	UserAgent string    `json:"user_agent" gorm:"size:512"`
	Metadata  string    `json:"metadata" gorm:"type:jsonb"`
	Hash      string    `json:"hash" gorm:"size:64"`
	CreatedAt time.Time `json:"created_at" gorm:"index:idx_audit_tenant,priority:2,sort:desc"`
}

// Webhook 租户级回调订阅。Events 为 JSON 数组，支持 "*" 匹配全部事件。
type Webhook struct {
	ID        string    `json:"id" gorm:"primaryKey;size:36"`
	TenantID  string    `json:"tenant_id" gorm:"size:36;index"`
	URL       string    `json:"url" gorm:"size:512"`
	Events    string    `json:"events" gorm:"type:jsonb"`
	Secret    string    `json:"secret" gorm:"size:255"`
	Status    string    `json:"status" gorm:"size:20"`
	CreatedAt time.Time `json:"created_at"`
}

func (Tenant) TableName() string         { return "tenants" }
func (Org) TableName() string            { return "orgs" }
func (User) TableName() string           { return "users" }
func (UserOrg) TableName() string        { return "user_orgs" }
func (Role) TableName() string           { return "roles" }
func (Permission) TableName() string     { return "permissions" }
func (RoleBinding) TableName() string    { return "role_bindings" }
func (App) TableName() string            { return "apps" }
func (TenantBranding) TableName() string { return "tenant_brandings" }
func (Identity) TableName() string       { return "identities" }
func (AuditLog) TableName() string       { return "audit_logs" }
func (Webhook) TableName() string        { return "webhooks" }

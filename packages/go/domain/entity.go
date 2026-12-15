package domain

import (
	"strings"
	"time"

	"gorm.io/gorm"
)

// Tenant 是一个隔离边界：拥有独立的组织树、用户池、应用与品牌配置。
type Tenant struct {
	Kind           string         `json:"kind" gorm:"size:20;default:business"`
	ID             string         `json:"id" gorm:"primaryKey;size:36"`
	Code           string         `json:"code" gorm:"size:64;uniqueIndex"`
	Name           string         `json:"name" gorm:"size:255"`
	Status         string         `json:"status" gorm:"size:20;default:active"`
	Domain         string         `json:"domain" gorm:"size:255"`
	Region         string         `json:"region,omitempty" gorm:"size:32;index:idx_tenants_region"`
	StorageMode    string         `json:"storage_mode" gorm:"size:20;default:shared"`
	AuthPolicy     string         `json:"auth_policy" gorm:"type:jsonb"`
	PasswordPolicy string         `json:"password_policy" gorm:"type:jsonb"`
	LoginPolicy    string         `json:"login_policy" gorm:"type:jsonb"`
	PolicyVersion  int64          `json:"policy_version" gorm:"default:1"`
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
	DeletedAt      gorm.DeletedAt `json:"deleted_at" gorm:"index"`

	Branding *TenantBranding `json:"branding,omitempty" gorm:"-"`
}

// Org 组织节点，Path 为物化路径（如 /rootID/childID），用于子树查询与权限继承。
type Org struct {
	ID        string `json:"id" gorm:"primaryKey;size:36"`
	TenantID  string `json:"tenant_id" gorm:"size:36;index:idx_orgs_tenant"`
	ParentID  string `json:"parent_id" gorm:"size:36;index"`
	Path      string `json:"path" gorm:"size:512;index:idx_orgs_tenant_path,priority:2"`
	Name      string `json:"name" gorm:"size:255"`
	Code      string `json:"code" gorm:"size:64;uniqueIndex:idx_orgs_tenant_code,priority:2"`
	SortOrder int    `json:"sort_order"`
	Status    string `json:"status" gorm:"size:20;default:active"`
	// MFAPolicy 是组织级 MFA 加强要求的 JSON 列；精确组织生效，不继承父组织。
	MFAPolicy string         `json:"mfa_policy,omitempty" gorm:"type:jsonb"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	DeletedAt gorm.DeletedAt `json:"deleted_at" gorm:"index"`
}

// BeforeCreate / BeforeUpdate 保证 mfa_policy 列始终是合法 JSON。
// PostgreSQL jsonb 拒绝空串（22P02），而领域上空串与 {} 同义表示未配置；
// 把规范化收口在实体写入边界，生产仓储与测试夹具走同一条规则。
func (o *Org) BeforeCreate(*gorm.DB) error {
	o.MFAPolicy = NormalizeOrgMFAPolicy(o.MFAPolicy)
	return nil
}

func (o *Org) BeforeUpdate(*gorm.DB) error {
	o.MFAPolicy = NormalizeOrgMFAPolicy(o.MFAPolicy)
	return nil
}

// User 用户。手机号与邮箱为双主标识，租户内各自唯一。
type User struct {
	ID                string `json:"id" gorm:"primaryKey;size:36"`
	TenantID          string `json:"tenant_id" gorm:"size:36;index:idx_users_tenant"`
	Username          string `json:"username" gorm:"size:64;uniqueIndex:idx_users_username,priority:2"`
	Phone             string `json:"phone" gorm:"size:32;uniqueIndex:idx_users_phone,priority:2"`
	Email             string `json:"email" gorm:"size:255;uniqueIndex:idx_users_email,priority:2"`
	PasswordHash      string `json:"-" gorm:"size:255"`
	DisplayName       string `json:"display_name" gorm:"size:255"`
	AvatarURL         string `json:"avatar_url" gorm:"size:512"`
	Title             string `json:"title" gorm:"size:255"`
	UserType          string `json:"user_type" gorm:"size:64"`
	PreferredLanguage string `json:"preferred_language" gorm:"size:35"`
	Locale            string `json:"locale" gorm:"size:35"`
	Timezone          string `json:"timezone" gorm:"size:64"`
	Status            string `json:"status" gorm:"size:20;default:active"`
	MFAEnabled        bool   `json:"mfa_enabled"`
	MFARequired       bool   `json:"mfa_required"`
	// 资料验证状态独立于联邦声明和资料变更；未验证为 nil。
	EmailVerifiedAt     *time.Time     `json:"-" gorm:"column:email_verified_at"`
	PhoneVerifiedAt     *time.Time     `json:"-" gorm:"column:phone_verified_at"`
	CredentialVersion   int64          `json:"-" gorm:"not null;default:1"`
	PrimaryMembershipID *string        `json:"-" gorm:"size:36"`
	FailedCount         int            `json:"-" gorm:"default:0"`
	LockedUntil         *time.Time     `json:"-"`
	LastLoginAt         *time.Time     `json:"last_login_at"`
	CreatedAt           time.Time      `json:"created_at"`
	UpdatedAt           time.Time      `json:"updated_at"`
	Version             int64          `json:"-" gorm:"default:1"`
	DeletedAt           gorm.DeletedAt `json:"deleted_at" gorm:"index"`
}

// UserOrg 是一次组织成员生命周期；结束后重新加入必须使用新的 ID。
// IsPrimary 从 User.PrimaryMembershipID 投影，不是另一份持久状态。
type UserOrg struct {
	ID        string     `json:"id" gorm:"primaryKey;size:36"`
	TenantID  string     `json:"tenant_id" gorm:"size:36;not null"`
	UserID    string     `json:"user_id" gorm:"size:36;not null"`
	OrgID     string     `json:"org_id" gorm:"size:36;not null"`
	Status    string     `json:"status" gorm:"size:20;not null;default:active"`
	Title     string     `json:"title" gorm:"size:255"`
	IsPrimary bool       `json:"is_primary" gorm:"-"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
	EndedAt   *time.Time `json:"ended_at,omitempty"`
}

// Role ownership and permission scope are independent. Empty OrgID allows a
// shared organization role definition; it does not grant tenant authority.
type Role struct {
	ScopeType   string `json:"scope_type" gorm:"size:20;default:organization"`
	ID          string `json:"id" gorm:"primaryKey;size:36"`
	TenantID    string `json:"tenant_id" gorm:"size:36;index:idx_roles_tenant"`
	OrgID       string `json:"org_id" gorm:"size:36"`
	Code        string `json:"code" gorm:"size:64;uniqueIndex:idx_roles_code,priority:2"`
	Name        string `json:"name" gorm:"size:255"`
	Description string `json:"description" gorm:"size:512"`
	ParentID    string `json:"parent_id" gorm:"size:36"`
	// PermissionIDs is a read-only projection populated by batch list reads.
	// It is never persisted on the roles table and is serialized by the
	// listRoles response DTO, not by unrelated role endpoints.
	PermissionIDs []string       `json:"-" gorm:"-"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
	DeletedAt     gorm.DeletedAt `json:"deleted_at" gorm:"index"`
}

// PermissionCodeConsoleAdmin 是租户内控制台的全通配权限码。
// 它只由 seed/显式授权产生，不来自 HTTP 路由推导。
const PermissionCodeConsoleAdmin = "console:admin"

// Permission 权限点。
type Permission struct {
	ID          string    `json:"id" gorm:"primaryKey;size:36"`
	TenantID    string    `json:"tenant_id" gorm:"size:36;index:idx_permissions_tenant"`
	Code        string    `json:"code" gorm:"size:64;uniqueIndex:idx_permissions_code,priority:2"`
	Resource    string    `json:"resource" gorm:"size:255"`
	Action      string    `json:"action" gorm:"size:64"`
	Effect      string    `json:"effect" gorm:"size:16;default:allow"`
	Description string    `json:"description" gorm:"size:512"`
	CreatedAt   time.Time `json:"created_at"`
}

// AppPermissionPoint 是应用自助注册的权限点。code 在应用内唯一，跨应用隔离靠
// app_id。与 permissions 表（IAM 管理面权限点）分表，避免与 console:admin 这类
// 管理权限混命名空间。
//
// 不变量：status=active 只表示「目录中已声明」，不表示任何主体已拥有该能力；
// 授权仍只由角色绑定决定，因此注册权限点不会让应用获得新能力。
type AppPermissionPoint struct {
	ID           string    `json:"id" gorm:"primaryKey;size:36"`
	TenantID     string    `json:"tenant_id" gorm:"size:36;not null;index:idx_point_app,priority:1"`
	AppID        string    `json:"app_id" gorm:"size:36;not null;index:idx_point_app,priority:2"`
	Code         string    `json:"code" gorm:"size:128;not null;uniqueIndex:uk_app_point,priority:3"`
	Name         string    `json:"name" gorm:"size:255;not null"`
	Description  string    `json:"description,omitempty" gorm:"size:512"`
	RiskLevel    string    `json:"risk_level" gorm:"size:16;not null;default:low"`
	Status       string    `json:"status" gorm:"size:16;not null;default:active"`
	ManifestHash string    `json:"manifest_hash" gorm:"size:64;not null"`
	Version      int64     `json:"version" gorm:"not null;default:1"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// AppVerifiedDomain 是应用通过 RFC 9728 well-known 挑战验证过的域名。
// 验证方式唯一，因此没有 method 字段；状态机由服务层推进。
type AppVerifiedDomain struct {
	ID         string     `json:"id" gorm:"primaryKey;size:36"`
	TenantID   string     `json:"tenant_id" gorm:"size:36;not null;uniqueIndex:uk_app_domain,priority:1"`
	AppID      string     `json:"app_id" gorm:"size:36;not null;uniqueIndex:uk_app_domain,priority:2"`
	Domain     string     `json:"domain" gorm:"size:253;not null;uniqueIndex:uk_app_domain,priority:3"`
	Challenge  string     `json:"challenge" gorm:"size:255;not null"`
	Status     string     `json:"status" gorm:"size:16;not null;index:idx_vd_expiry"`
	VerifiedAt *time.Time `json:"verified_at,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty" gorm:"index:idx_vd_expiry"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

// RoleExclusion 声明两个互斥角色；RoleAID < RoleBID，存储顺序由服务层规范化。
type RoleExclusion struct {
	ID        string    `json:"id" gorm:"primaryKey;size:36"`
	TenantID  string    `json:"tenant_id" gorm:"size:36;index"`
	RoleAID   string    `json:"role_a_id" gorm:"size:36"`
	RoleBID   string    `json:"role_b_id" gorm:"size:36"`
	CreatedAt time.Time `json:"created_at"`
}

// RolePermission 角色-权限关联，供 rbac.PolicyStore 加载策略。
type RolePermission struct {
	TenantID     string    `json:"tenant_id" gorm:"primaryKey;size:36"`
	RoleID       string    `json:"role_id" gorm:"primaryKey;size:36"`
	PermissionID string    `json:"permission_id" gorm:"primaryKey;size:36"`
	CreatedAt    time.Time `json:"created_at"`
}

// RoleBinding 用户-角色绑定，OrgID + Inherit 决定组织范围与是否向子组织继承。
type RoleBinding struct {
	SourceType   string     `json:"source_type" gorm:"size:20;default:membership"`
	ID           string     `json:"id" gorm:"primaryKey;size:36"`
	TenantID     string     `json:"tenant_id" gorm:"size:36;index:idx_role_bindings_tenant"`
	OrgID        string     `json:"org_id" gorm:"size:36"`
	UserID       string     `json:"user_id" gorm:"size:36;index:idx_role_bindings_user,priority:2"`
	RoleID       string     `json:"role_id" gorm:"size:36"`
	Inherit      bool       `json:"inherit"`
	MembershipID *string    `json:"membership_id,omitempty" gorm:"size:36"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
}

// App 已注册的应用（OIDC Client）。
type App struct {
	ClientType              string `json:"client_type" gorm:"size:20;not null;default:public"`
	TokenEndpointAuthMethod string `json:"token_endpoint_auth_method" gorm:"size:32;not null;default:none"`
	// ServiceAccountID 是 client_credentials app 的机器 subject（svc_ 前缀）。
	// 非机器 app 为空；与 user 身份分离，不进入 users/SCIM。
	ServiceAccountID                 string `json:"service_account_id,omitempty" gorm:"size:36"`
	Scopes                           string `json:"scopes" gorm:"type:jsonb;not null;default:'[\"openid\",\"profile\"]'"`
	ResourceAudiences                string `json:"resource_audiences" gorm:"type:jsonb;not null;default:'[\"iam-userinfo\"]'"`
	PostLogoutRedirectURIs           string `json:"post_logout_redirect_uris" gorm:"type:jsonb;not null;default:'[]'"`
	BackChannelLogoutURI             string `json:"back_channel_logout_uri" gorm:"size:2048;not null;default:''"`
	BackChannelLogoutSessionRequired bool   `json:"back_channel_logout_session_required" gorm:"not null;default:false"`
	ID                               string `json:"id" gorm:"primaryKey;size:36"`
	TenantID                         string `json:"tenant_id" gorm:"size:36;index:idx_apps_tenant"`
	ClientID                         string `json:"client_id" gorm:"size:128;uniqueIndex:idx_apps_client,priority:2"`
	// Builtin 标记由部署/种子登记的系统客户端（如 console、pages-web）。
	// 只允许受控配置写入；管理端注册不能自报内置，内置客户端也不能删除或停用。
	Builtin        bool      `json:"is_builtin" gorm:"column:is_builtin;not null;default:false"`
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
// ConfigJSON/Version/PublishedAt 描述已发布版本；DraftJSON/DraftVersion 仅供管理端。
// 不变量：草稿从不出现在公开端点，发布只会把草稿提升为已发布版本并递增 Version。
type TenantBranding struct {
	ID           string     `json:"id" gorm:"primaryKey;size:36"`
	TenantID     string     `json:"tenant_id" gorm:"size:36;uniqueIndex"`
	ConfigJSON   string     `json:"config_json" gorm:"type:jsonb"`
	Version      int        `json:"version" gorm:"default:1"`
	PublishedAt  *time.Time `json:"published_at"`
	DraftJSON    string     `json:"draft_json" gorm:"type:jsonb"`
	DraftVersion int        `json:"draft_version" gorm:"default:0"`
	CreatedAt    time.Time  `json:"created_at"`
}

// BeforeCreate / BeforeUpdate 把未配置的品牌 JSON 规范为 {}：jsonb/JSON 列
// 不接受空串，而领域上「空」与「无覆盖」同义。
func (b *TenantBranding) BeforeCreate(*gorm.DB) error {
	b.normalizeJSON()
	return nil
}
func (b *TenantBranding) BeforeUpdate(*gorm.DB) error {
	b.normalizeJSON()
	return nil
}
func (b *TenantBranding) normalizeJSON() {
	b.ConfigJSON = normalizeJSONValue(b.ConfigJSON, "{}")
	b.DraftJSON = normalizeJSONValue(b.DraftJSON, "{}")
}

// AppBranding 是应用级登录页品牌 overlay：只存应用要覆盖的字段，
// 缺省字段在服务端与租户已发布品牌逐字段合并。ConfigJSON/Version/PublishedAt
// 描述已发布版本；DraftJSON/DraftVersion 仅供管理端，公开端点不可见。
type AppBranding struct {
	ID           string     `json:"id" gorm:"primaryKey;size:36"`
	TenantID     string     `json:"tenant_id" gorm:"size:36;uniqueIndex:uk_app_branding,priority:1"`
	AppID        string     `json:"app_id" gorm:"size:36;uniqueIndex:uk_app_branding,priority:2"`
	ConfigJSON   string     `json:"config_json" gorm:"type:jsonb"`
	Version      int        `json:"version" gorm:"default:1"`
	PublishedAt  *time.Time `json:"published_at"`
	DraftJSON    string     `json:"draft_json" gorm:"type:jsonb"`
	DraftVersion int        `json:"draft_version" gorm:"default:0"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

func (b *AppBranding) BeforeCreate(*gorm.DB) error {
	b.normalizeJSON()
	return nil
}
func (b *AppBranding) BeforeUpdate(*gorm.DB) error {
	b.normalizeJSON()
	return nil
}
func (b *AppBranding) normalizeJSON() {
	b.ConfigJSON = normalizeJSONValue(b.ConfigJSON, "{}")
	b.DraftJSON = normalizeJSONValue(b.DraftJSON, "{}")
}

// normalizeJSONValue 把空字符串映射为合法 JSON 默认值；非空值原样保留，
// 让数据库继续拒绝真正损坏的 JSON。
func normalizeJSONValue(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

// WebAuthnCredential 是已注册的 Passkey/安全密钥。
// Data 保存 go-webauthn Credential 的 JSON（含公钥、attestation 与认证器标志），
// CredentialID 单独列便于断言时按凭据 ID 检索与租户内唯一约束。
type WebAuthnCredential struct {
	ID              string     `json:"id" gorm:"primaryKey;size:64"`
	TenantID        string     `json:"tenant_id" gorm:"size:36;uniqueIndex:idx_webauthn_cred_tenant_cred,priority:1;index:idx_webauthn_cred_tenant_user,priority:1"`
	UserID          string     `json:"user_id" gorm:"size:36;index:idx_webauthn_cred_tenant_user,priority:2"`
	AuthenticatorID string     `json:"authenticator_id" gorm:"size:36;not null"`
	CredentialID    []byte     `json:"credential_id" gorm:"uniqueIndex:idx_webauthn_cred_tenant_cred,priority:2"`
	Data            string     `json:"data" gorm:"type:jsonb"`
	SignCount       uint32     `json:"sign_count"`
	CreatedAt       time.Time  `json:"created_at"`
	LastUsedAt      *time.Time `json:"last_used_at"`
}

// TableName 固定表名，避免 GORM 把 WebAuthn 拆成 web_authn。
func (WebAuthnCredential) TableName() string { return "webauthn_credentials" }

// IdentityProvider 是租户级的外部身份源（OIDC/SAML/CAS/LDAP）。
// Config 保存该类型的连接参数与 Claim 映射，密钥类字段落库前由管理面加密或脱敏。
type IdentityProvider struct {
	ID        string    `json:"id" gorm:"primaryKey;size:64"`
	TenantID  string    `json:"tenant_id" gorm:"size:36;uniqueIndex:idx_idp_tenant_key,priority:1;index:idx_idp_tenant"`
	Key       string    `json:"key" gorm:"size:64;uniqueIndex:idx_idp_tenant_key,priority:2"`
	Type      string    `json:"type" gorm:"size:20"`
	Name      string    `json:"name" gorm:"size:255"`
	Config    string    `json:"config" gorm:"type:jsonb"`
	Status    string    `json:"status" gorm:"size:20;default:active"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (IdentityProvider) TableName() string { return "identity_providers" }

// SCIMToken 是 SCIM 2.0 供应接口的租户级 Bearer Token；仅保存哈希与前缀。
type SCIMToken struct {
	ID         string     `json:"id" gorm:"primaryKey;size:64"`
	TenantID   string     `json:"tenant_id" gorm:"size:36;index:idx_scim_token_tenant"`
	Name       string     `json:"name" gorm:"size:255"`
	UserID     *string    `json:"user_id,omitempty" gorm:"size:36;index:idx_scim_token_user"`
	Prefix     string     `json:"prefix" gorm:"size:32"`
	TokenHash  string     `json:"token_hash" gorm:"size:64;uniqueIndex"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
}

func (SCIMToken) TableName() string { return "scim_tokens" }

// Identity 联邦身份绑定（SAML/CAS/LDAP/社交登录）。
// 绑定键含来源命名空间：同一 subject 在不同发行者/目录不是同一身份。
type Identity struct {
	ID              string    `json:"id" gorm:"primaryKey;size:36"`
	TenantID        string    `json:"tenant_id" gorm:"size:36;index:idx_identities_tenant;uniqueIndex:idx_identities_source_subject,priority:2"`
	UserID          string    `json:"user_id" gorm:"size:36"`
	Provider        string    `json:"provider" gorm:"size:64;uniqueIndex:idx_identities_source_subject,priority:3"`
	SourceNamespace string    `json:"source_namespace" gorm:"size:255;not null;default:'';uniqueIndex:idx_identities_source_subject,priority:4"`
	ExternalID      string    `json:"external_id" gorm:"size:255;uniqueIndex:idx_identities_source_subject,priority:5"`
	Status          string    `json:"status" gorm:"size:20;not null;default:'active';uniqueIndex:idx_identities_source_subject,priority:6"`
	Metadata        string    `json:"metadata" gorm:"type:jsonb"`
	CreatedAt       time.Time `json:"created_at"`
}

// AuditLog 审计日志，Hash 为哈希链节点，防止篡改。
type AuditLog struct {
	ID        int64     `json:"id" gorm:"primaryKey;autoIncrement"`
	TenantID  string    `json:"tenant_id" gorm:"size:36;index:idx_audit_tenant,priority:2;uniqueIndex:idx_audit_event,priority:1;uniqueIndex:idx_audit_chain,priority:1"`
	Sequence  int64     `json:"sequence" gorm:"column:sequence;default:0;uniqueIndex:idx_audit_chain,priority:2"`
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
func (RolePermission) TableName() string { return "role_permissions" }
func (RoleBinding) TableName() string    { return "role_bindings" }
func (App) TableName() string            { return "apps" }
func (TenantBranding) TableName() string { return "tenant_brandings" }
func (Identity) TableName() string       { return "identities" }
func (AuditLog) TableName() string       { return "audit_logs" }
func (Webhook) TableName() string        { return "webhooks" }

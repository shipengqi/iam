package domain

import "time"

const (
	TenantBusiness    = "business"
	TenantPlatform    = "platform"
	ScopeTenant       = "tenant"
	ScopeOrganization = "organization"
	BindingMembership = "membership"
	BindingTenant     = "tenant"
)

// RoleDelegation pairs one delegating source with one role and its full scope.
// It confers delegation eligibility, never permission to use the target role.
type RoleDelegation struct {
	ID                string     `json:"id" gorm:"primaryKey;size:36"`
	TenantID          string     `json:"tenant_id" gorm:"size:36"`
	DelegateBindingID string     `json:"delegate_binding_id" gorm:"size:36"`
	RoleID            string     `json:"role_id" gorm:"size:36"`
	ScopeType         string     `json:"scope_type" gorm:"size:20"`
	OrgID             string     `json:"org_id" gorm:"size:36"`
	Inherit           bool       `json:"inherit"`
	CreatedAt         time.Time  `json:"created_at"`
	RevokedAt         *time.Time `json:"revoked_at,omitempty"`
	ExpiresAt         *time.Time `json:"expires_at,omitempty"`
}

func (RoleDelegation) TableName() string { return "role_delegations" }

// PlatformDomain is a singleton registration, created only by operator bootstrap.
type PlatformDomain struct {
	ID       string `gorm:"primaryKey;size:20"`
	TenantID string `gorm:"size:36;uniqueIndex"`
}

func (PlatformDomain) TableName() string { return "platform_domains" }

// PlatformAccount reuses authentication storage, with independent provenance.
type PlatformAccount struct {
	TenantID  string    `json:"tenant_id" gorm:"primaryKey;size:36"`
	UserID    string    `json:"user_id" gorm:"primaryKey;size:36"`
	CreatedAt time.Time `json:"created_at"`
}

func (PlatformAccount) TableName() string { return "platform_accounts" }

type PlatformGrant struct {
	ID             string     `json:"id" gorm:"primaryKey;size:36"`
	TenantID       string     `json:"tenant_id" gorm:"size:36"`
	UserID         string     `json:"user_id" gorm:"size:36"`
	Capability     string     `json:"capability" gorm:"size:64"`
	TargetTenantID *string    `json:"target_tenant_id,omitempty" gorm:"size:36"`
	CreatedAt      time.Time  `json:"created_at"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
}

func (PlatformGrant) TableName() string { return "platform_grants" }

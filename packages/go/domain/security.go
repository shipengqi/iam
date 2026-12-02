package domain

import (
	"context"
	"time"
)

type credentialVersionKey struct{}

// WithCredentialVersion carries a version from server-verified authentication
// facts, never a browser field or a later read of the current account.
func WithCredentialVersion(ctx context.Context, version int64) context.Context {
	return context.WithValue(ctx, credentialVersionKey{}, version)
}
func CredentialVersionFromContext(ctx context.Context) int64 {
	v, _ := ctx.Value(credentialVersionKey{}).(int64)
	return v
}

// CanAuthenticate is the one predicate for "this User Account may be used as
// a login subject". Membership state is deliberately absent: ADR-0001 keeps
// account status independent of any organization membership.
func (u User) CanAuthenticate() bool {
	return u.Status == AccountActive && !u.DeletedAt.Valid
}

const (
	AccountActive        = "active"
	AccountSuspended     = "suspended"
	MembershipActive     = "active"
	MembershipSuspended  = "suspended"
	MembershipEnded      = "ended"
	AuthenticatorPending = "pending"
	AuthenticatorActive  = "active"
	AuthenticatorRevoked = "revoked"
)

// Authenticator 保存具体认证器的可用性；不代表本次认证保证。
type Authenticator struct {
	ID               string     `json:"id" gorm:"primaryKey;size:36"`
	TenantID         string     `json:"tenant_id" gorm:"size:36;not null"`
	UserID           string     `json:"user_id" gorm:"size:36;not null"`
	Kind             string     `json:"kind" gorm:"size:20;not null"`
	Status           string     `json:"status" gorm:"size:20;not null;default:pending"`
	SecretCiphertext string     `json:"-" gorm:"type:text"`
	LastUsedStep     *int64     `json:"-"`
	CreatedAt        time.Time  `json:"created_at"`
	ConfirmedAt      *time.Time `json:"confirmed_at,omitempty"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
}

func (Authenticator) TableName() string { return "authenticators" }

// RecoveryBatch 绑定到认证器；换批和认证器撤销使整个批次失效。
type RecoveryBatch struct {
	ID              string     `json:"id" gorm:"primaryKey;size:36"`
	TenantID        string     `json:"tenant_id" gorm:"size:36;not null"`
	UserID          string     `json:"user_id" gorm:"size:36;not null"`
	AuthenticatorID string     `json:"authenticator_id" gorm:"size:36;not null"`
	CreatedAt       time.Time  `json:"created_at"`
	RevokedAt       *time.Time `json:"revoked_at,omitempty"`
}

func (RecoveryBatch) TableName() string { return "recovery_batches" }

type RecoveryCode struct {
	ID       string     `json:"-" gorm:"primaryKey;size:36"`
	TenantID string     `json:"-" gorm:"size:36;not null"`
	BatchID  string     `json:"-" gorm:"size:36;not null"`
	Salt     string     `json:"-" gorm:"size:64;not null"`
	Digest   string     `json:"-" gorm:"size:64;not null"`
	UsedAt   *time.Time `json:"-"`
}

func (RecoveryCode) TableName() string { return "recovery_codes" }

package consent

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type grantRow struct {
	ID        string     `gorm:"column:id;primaryKey;size:64"`
	TenantID  string     `gorm:"column:tenant_id;size:64"`
	UserID    string     `gorm:"column:user_id;size:64"`
	ClientID  string     `gorm:"column:client_id;size:128"`
	Scopes    string     `gorm:"column:scopes;type:text"`
	GrantedAt time.Time  `gorm:"column:granted_at"`
	RevokedAt *time.Time `gorm:"column:revoked_at"`
	Version   int64      `gorm:"column:version"`
	CreatedAt time.Time  `gorm:"column:created_at"`
	UpdatedAt time.Time  `gorm:"column:updated_at"`
}

func (grantRow) TableName() string { return "oauth_grants" }

// GormStore is the production persistence seam.
type GormStore struct{ store *db.Store }

func NewGormStore(store *db.Store) *GormStore { return &GormStore{store: store} }

var _ Store = (*GormStore)(nil)

func (g *GormStore) query(ctx context.Context, op string) (*gorm.DB, error) {
	spec, err := db.System(op)
	if err != nil {
		return nil, err
	}
	q, err := g.store.Query(domain.WithSystemCall(ctx), spec)
	if err != nil {
		return nil, err
	}
	return q, nil
}

func rowToGrant(row grantRow) Grant {
	return Grant{
		ID: row.ID, TenantID: row.TenantID, UserID: row.UserID, ClientID: row.ClientID,
		Scopes: row.Scopes, GrantedAt: row.GrantedAt, RevokedAt: row.RevokedAt, Version: row.Version,
	}
}

func (g *GormStore) Active(ctx context.Context, tenantID, userID, clientID string) (*Grant, error) {
	q, err := g.query(ctx, "grant-active")
	if err != nil {
		return nil, err
	}
	var row grantRow
	err = q.Where("tenant_id = ? AND user_id = ? AND client_id = ? AND revoked_at IS NULL", tenantID, userID, clientID).First(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNoGrant
	}
	if err != nil {
		return nil, fmt.Errorf("consent: load active grant: %w", err)
	}
	grant := rowToGrant(row)
	return &grant, nil
}

func (g *GormStore) ListActive(ctx context.Context, tenantID, userID string) ([]Grant, error) {
	q, err := g.query(ctx, "grant-list")
	if err != nil {
		return nil, err
	}
	var rows []grantRow
	if err := q.Where("tenant_id = ? AND user_id = ? AND revoked_at IS NULL", tenantID, userID).
		Order("granted_at DESC").Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("consent: list grants: %w", err)
	}
	out := make([]Grant, 0, len(rows))
	for _, row := range rows {
		out = append(out, rowToGrant(row))
	}
	return out, nil
}

func (g *GormStore) Save(ctx context.Context, grant Grant) error {
	q, err := g.query(ctx, "grant-save")
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	row := grantRow{
		ID: grant.ID, TenantID: grant.TenantID, UserID: grant.UserID, ClientID: grant.ClientID,
		Scopes: grant.Scopes, GrantedAt: grant.GrantedAt, RevokedAt: nil, Version: grant.Version,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := q.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "id"}},
		DoUpdates: clause.AssignmentColumns([]string{"scopes", "version", "updated_at"}),
	}).Create(&row).Error; err != nil {
		return fmt.Errorf("consent: save grant: %w", err)
	}
	return nil
}

func (g *GormStore) Revoke(ctx context.Context, tenantID, userID, clientID string) error {
	q, err := g.query(ctx, "grant-revoke")
	if err != nil {
		return err
	}
	if err := q.Model(&grantRow{}).
		Where("tenant_id = ? AND user_id = ? AND client_id = ? AND revoked_at IS NULL", tenantID, userID, clientID).
		Update("revoked_at", time.Now().UTC()).Error; err != nil {
		return fmt.Errorf("consent: revoke grant: %w", err)
	}
	return nil
}

// MemoryStore is the explicit test adapter.
type MemoryStore struct {
	mu     sync.Mutex
	grants []Grant
}

var _ Store = (*MemoryStore)(nil)

func (m *MemoryStore) Active(_ context.Context, tenantID, userID, clientID string) (*Grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.grants {
		g := m.grants[i]
		if g.TenantID == tenantID && g.UserID == userID && g.ClientID == clientID && g.RevokedAt == nil {
			out := g
			return &out, nil
		}
	}
	return nil, ErrNoGrant
}

func (m *MemoryStore) ListActive(_ context.Context, tenantID, userID string) ([]Grant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Grant{}
	for _, g := range m.grants {
		if g.TenantID == tenantID && g.UserID == userID && g.RevokedAt == nil {
			out = append(out, g)
		}
	}
	return out, nil
}

func (m *MemoryStore) Save(_ context.Context, grant Grant) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.grants {
		if m.grants[i].TenantID == grant.TenantID && m.grants[i].UserID == grant.UserID &&
			m.grants[i].ClientID == grant.ClientID && m.grants[i].RevokedAt == nil {
			m.grants[i] = grant
			return nil
		}
	}
	m.grants = append(m.grants, grant)
	return nil
}

func (m *MemoryStore) Revoke(_ context.Context, tenantID, userID, clientID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	for i := range m.grants {
		if m.grants[i].TenantID == tenantID && m.grants[i].UserID == userID &&
			m.grants[i].ClientID == clientID && m.grants[i].RevokedAt == nil {
			m.grants[i].RevokedAt = &now
		}
	}
	return nil
}

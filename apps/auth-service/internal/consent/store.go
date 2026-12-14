package consent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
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

// newGrantID 生成授权记录主键。并发提交可能落在同一纳秒上，时间戳主键会让
// 一次正常授权撞主键变成 500，因此改用 128 位随机值（列宽 64，前缀 g_）。
func newGrantID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("consent: generate grant id: %w", err)
	}
	return "g_" + hex.EncodeToString(b), nil
}

// firstActive 读回一条 active 授权；没有 active 记录返回 ErrNoGrant。
func firstActive(q *gorm.DB, userID, clientID string) (*Grant, error) {
	var row grantRow
	err := q.Where("user_id = ? AND client_id = ? AND revoked_at IS NULL", userID, clientID).First(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNoGrant
	}
	if err != nil {
		return nil, fmt.Errorf("consent: load active grant: %w", err)
	}
	grant := rowToGrant(row)
	return &grant, nil
}

func (g *GormStore) Active(ctx context.Context, tenantID, userID, clientID string) (*Grant, error) {
	q, err := g.query(ctx, "grant-active")
	if err != nil {
		return nil, err
	}
	return firstActive(q.Where("tenant_id = ?", tenantID), userID, clientID)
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

// lockSubject 用 FOR UPDATE 锁住主体行，把同一 (tenant, user) 的授权写入串行化。
// 唯一索引只保证「每个主体最多一条 active」，拦不住两个并发事务同时读到「无
// active」后各自插入；锁主体行后先到的事务提交、后到的事务重新读到已存在的授权
// 并在其上合并。主体不存在说明这次授权没有可归属的用户，fail-closed 而不是留下
// 一条指向不存在用户的同意记录。
func lockSubject(q *gorm.DB, tenantID, userID string) error {
	var subject domain.User
	err := q.Clauses(clause.Locking{Strength: "UPDATE"}).
		First(&subject, "tenant_id = ? AND id = ?", tenantID, userID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return fmt.Errorf("consent: subject %s/%s not found", tenantID, userID)
	}
	if err != nil {
		return fmt.Errorf("consent: lock subject: %w", err)
	}
	return nil
}

func (g *GormStore) GrantActive(ctx context.Context, tenantID, userID, clientID, scopes string) error {
	return g.store.WithinSystem(ctx, "consent grant", func(_ context.Context, q *gorm.DB) error {
		if err := lockSubject(q, tenantID, userID); err != nil {
			return err
		}
		current, err := firstActive(q.Where("tenant_id = ?", tenantID), userID, clientID)
		if err != nil && !errors.Is(err, ErrNoGrant) {
			return err
		}
		merged, version := grantedScopes(current, scopes)
		now := time.Now().UTC()
		if current == nil {
			id, err := newGrantID()
			if err != nil {
				return err
			}
			row := grantRow{
				ID: id, TenantID: tenantID, UserID: userID, ClientID: clientID,
				Scopes: merged, GrantedAt: now, Version: version, CreatedAt: now, UpdatedAt: now,
			}
			if err := q.Create(&row).Error; err != nil {
				return fmt.Errorf("consent: create grant: %w", err)
			}
			return nil
		}
		// 复用 active 记录主键：唯一索引 (tenant,user,client) 保证每主体只有一条 active。
		if err := q.Model(&grantRow{}).Where("tenant_id = ? AND id = ?", tenantID, current.ID).
			Updates(map[string]any{"scopes": merged, "version": version, "updated_at": now}).Error; err != nil {
			return fmt.Errorf("consent: update grant: %w", err)
		}
		return nil
	})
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

func (m *MemoryStore) GrantActive(_ context.Context, tenantID, userID, clientID, scopes string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.grants {
		g := &m.grants[i]
		if g.TenantID == tenantID && g.UserID == userID && g.ClientID == clientID && g.RevokedAt == nil {
			g.Scopes, g.Version = grantedScopes(g, scopes)
			return nil
		}
	}
	id, err := newGrantID()
	if err != nil {
		return err
	}
	merged, version := grantedScopes(nil, scopes)
	m.grants = append(m.grants, Grant{
		ID: id, TenantID: tenantID, UserID: userID, ClientID: clientID,
		Scopes: merged, GrantedAt: time.Now().UTC(), Version: version,
	})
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

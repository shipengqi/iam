package oidc

import (
	"context"
	"fmt"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/secret"
	"gorm.io/gorm/clause"
)

// KeyStore 是签名密钥的持久化 seam。生产实现用 DB；测试可用内存替身。
// 所有操作按 tenantID 隔离，空串表示系统环（平台级 token）。
type KeyStore interface {
	LoadAll(ctx context.Context) ([]KeyRecord, error)
	LoadTenant(ctx context.Context, tenantID string) ([]KeyRecord, error)
	// Save 写入/更新一把密钥（按 kid 幂等）。privatePEM 由调用方已加密。
	Save(ctx context.Context, rec KeyRecord, privatePEM string) error
	// RetireOthers 把该租户除 keepKid 外的 active key 标为 retired。
	RetireOthers(ctx context.Context, tenantID, keepKid string) error
}

// KeyLifecycleStore 是签名密钥轮换、应急吊销与过期旧钥清理的可选持久化扩展。
type KeyLifecycleStore interface {
	Rotate(ctx context.Context, tenantID string, rec KeyRecord, privatePEM string) error
	Revoke(ctx context.Context, tenantID, kid string) error
	DeleteRetiredBefore(ctx context.Context, tenantID string, cutoff time.Time) (int64, error)
}

// KeyVersionStore 是 KeyStore 的可选权威版本扩展：返回租户密钥环的轻量版本标识，
// 必须随密钥新增、retire、revoke 与删除而变化，且不得解密私钥。
// KeyManager 在每次签发、验签与 JWKS 输出前核对它；版本变化时整体替换租户环，
// 因此多副本轮换/吊销不依赖 MQ 消息送达，版本读取失败则 fail-closed。
type KeyVersionStore interface {
	LoadTenantVersion(ctx context.Context, tenantID string) (string, error)
}

// GormKeyStore 用同一 DB 持久化 JWKS（跨实例共享）。
type GormKeyStore struct {
	store *db.Store
}

func NewGormKeyStore(store *db.Store) *GormKeyStore { return &GormKeyStore{store: store} }

var (
	_ KeyStore          = (*GormKeyStore)(nil)
	_ KeyLifecycleStore = (*GormKeyStore)(nil)
	_ KeyVersionStore   = (*GormKeyStore)(nil)
)

type keyRow struct {
	Kid        string    `gorm:"column:kid;primaryKey;size:64"`
	TenantID   string    `gorm:"column:tenant_id;size:64;index"`
	PrivateKey string    `gorm:"column:private_key;type:text"`
	PublicKey  string    `gorm:"column:public_key;type:text"`
	Algorithm  string    `gorm:"column:algorithm;size:16"`
	Status     string    `gorm:"column:status;size:16"`
	Version    int64     `gorm:"column:version"`
	CreatedAt  time.Time `gorm:"column:created_at"`
	UpdatedAt  time.Time `gorm:"column:updated_at"`
}

func (keyRow) TableName() string { return "jwks_keys" }

func (g *GormKeyStore) systemCtx(ctx context.Context) context.Context {
	return domain.WithSystemCall(ctx)
}

func (g *GormKeyStore) rowsToRecords(rows []keyRow) ([]KeyRecord, error) {
	out := make([]KeyRecord, 0, len(rows))
	for _, row := range rows {
		plain, err := secret.Decrypt(row.PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("jwks: decrypt key %s: %w", row.Kid, err)
		}
		out = append(out, KeyRecord{
			Kid: row.Kid, TenantID: row.TenantID, PrivatePEM: plain, PublicPEM: row.PublicKey,
			Status: row.Status, Version: row.Version,
			CreatedAt: row.CreatedAt, UpdatedAt: row.UpdatedAt,
		})
	}
	return out, nil
}

// LoadAll 读取全部密钥（含 retired，供历史 token 验签）。私钥在此解密。
func (g *GormKeyStore) LoadAll(ctx context.Context) ([]KeyRecord, error) {
	spec, err := db.System("jwks-load")
	if err != nil {
		return nil, err
	}
	q, err := g.store.Query(g.systemCtx(ctx), spec)
	if err != nil {
		return nil, err
	}
	var rows []keyRow
	if err := q.Where("status <> ?", "revoked").Order("created_at ASC").Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("jwks: load keys: %w", err)
	}
	return g.rowsToRecords(rows)
}

// LoadTenant 只读指定租户的未吊销密钥。
func (g *GormKeyStore) LoadTenant(ctx context.Context, tenantID string) ([]KeyRecord, error) {
	spec, err := db.System("jwks-load-tenant")
	if err != nil {
		return nil, err
	}
	q, err := g.store.Query(g.systemCtx(ctx), spec)
	if err != nil {
		return nil, err
	}
	var rows []keyRow
	if err := q.Where("tenant_id = ? AND status <> ?", tenantID, "revoked").Order("created_at ASC").Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("jwks: load keys for tenant %s: %w", tenantID, err)
	}
	return g.rowsToRecords(rows)
}

// LoadTenantVersion 只读该租户全部密钥行（含 retired/revoked）的元数据并计算
// 确定性摘要，用于多副本核对内存环是否仍与主库一致；不读取私钥密文。
func (g *GormKeyStore) LoadTenantVersion(ctx context.Context, tenantID string) (string, error) {
	spec, err := db.System("jwks-version")
	if err != nil {
		return "", err
	}
	q, err := g.store.Query(g.systemCtx(ctx), spec)
	if err != nil {
		return "", err
	}
	var rows []keyRow
	if err := q.Select("kid", "status", "version").
		Where("tenant_id = ?", tenantID).
		Order("kid ASC").
		Find(&rows).Error; err != nil {
		return "", fmt.Errorf("jwks: load key version for tenant %s: %w", tenantID, err)
	}
	if len(rows) == 0 {
		return "", nil
	}
	records := make([]KeyRecord, 0, len(rows))
	for _, row := range rows {
		records = append(records, KeyRecord{Kid: row.Kid, TenantID: tenantID, Status: row.Status, Version: row.Version})
	}
	return keyRingFingerprint(records), nil
}

// Save 按 kid upsert。privatePEM 必须是已加密文本。
func (g *GormKeyStore) Save(ctx context.Context, rec KeyRecord, privatePEM string) error {
	spec, err := db.System("jwks-save")
	if err != nil {
		return err
	}
	q, err := g.store.Query(g.systemCtx(ctx), spec)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	row := keyRow{
		Kid: rec.Kid, TenantID: rec.TenantID, PrivateKey: privatePEM, PublicKey: rec.PublicPEM,
		Algorithm: "RS256", Status: rec.Status, Version: rec.Version,
		CreatedAt: now, UpdatedAt: now,
	}
	err = q.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "kid"}},
		DoUpdates: clause.AssignmentColumns([]string{"private_key", "public_key", "status", "version", "updated_at"}),
	}).Create(&row).Error
	if err != nil {
		return fmt.Errorf("jwks: save key %s: %w", rec.Kid, err)
	}
	return nil
}

// RetireOthers 把该租户除 keepKid 外的 active key 标为 retired。
func (g *GormKeyStore) RetireOthers(ctx context.Context, tenantID, keepKid string) error {
	spec, err := db.System("jwks-retire")
	if err != nil {
		return err
	}
	q, err := g.store.Query(g.systemCtx(ctx), spec)
	if err != nil {
		return err
	}
	if err := q.Model(&keyRow{}).
		Where("tenant_id = ? AND status = ? AND kid <> ?", tenantID, "active", keepKid).
		Updates(map[string]any{"status": "retired", "updated_at": time.Now().UTC()}).Error; err != nil {
		return fmt.Errorf("jwks: retire old keys for tenant %s: %w", tenantID, err)
	}
	return nil
}

// Rotate 在单事务内把旧 active 标为 retired 并写入新 active，避免部分唯一索引冲突与空窗。
func (g *GormKeyStore) Rotate(ctx context.Context, tenantID string, rec KeyRecord, privatePEM string) error {
	now := time.Now().UTC()
	return g.store.Within(g.systemCtx(ctx), nil, func(txCtx context.Context) error {
		spec, err := db.System("jwks-rotate")
		if err != nil {
			return err
		}
		q, err := g.store.Query(txCtx, spec)
		if err != nil {
			return err
		}
		if err := q.Model(&keyRow{}).
			Where("tenant_id = ? AND status = ?", tenantID, "active").
			Updates(map[string]any{"status": "retired", "updated_at": now}).Error; err != nil {
			return fmt.Errorf("jwks: retire active key for tenant %s: %w", tenantID, err)
		}
		row := keyRow{
			Kid: rec.Kid, TenantID: tenantID, PrivateKey: privatePEM, PublicKey: rec.PublicPEM,
			Algorithm: "RS256", Status: "active", Version: rec.Version,
			CreatedAt: now, UpdatedAt: now,
		}
		if err := q.Create(&row).Error; err != nil {
			return fmt.Errorf("jwks: save rotated key %s: %w", rec.Kid, err)
		}
		return nil
	})
}

// Revoke 应急吊销指定 kid，立即从验签与 JWKS 中排除。
func (g *GormKeyStore) Revoke(ctx context.Context, tenantID, kid string) error {
	spec, err := db.System("jwks-revoke")
	if err != nil {
		return err
	}
	q, err := g.store.Query(g.systemCtx(ctx), spec)
	if err != nil {
		return err
	}
	return q.Model(&keyRow{}).
		Where("tenant_id = ? AND kid = ?", tenantID, kid).
		Updates(map[string]any{"status": "revoked", "updated_at": time.Now().UTC()}).Error
}

// DeleteRetiredBefore 清理宽限期已过的 retired 旧钥，防止 JWKS 与密钥表无限膨胀。
func (g *GormKeyStore) DeleteRetiredBefore(ctx context.Context, tenantID string, cutoff time.Time) (int64, error) {
	spec, err := db.System("jwks-prune")
	if err != nil {
		return 0, err
	}
	q, err := g.store.Query(g.systemCtx(ctx), spec)
	if err != nil {
		return 0, err
	}
	res := q.Where("tenant_id = ? AND status = ? AND updated_at < ?", tenantID, "retired", cutoff).Delete(&keyRow{})
	return res.RowsAffected, res.Error
}

// encryptPrivate 加密私钥；生产必须配置 IDP_ENCRYPTION_KEY，否则明文落库仅用于本地开发。
func encryptPrivate(plain string) (string, error) {
	if !secret.Enabled() {
		fmt.Println("WARNING: IDP_ENCRYPTION_KEY not set; JWKS private key stored in plaintext (dev only)")
	}
	return secret.Encrypt(plain)
}

// EnsureActiveKey 是启动期入口：每个租户有 active key 则导入共享，否则生成并持久化。
// tenantIDs 为空时只确保系统环（空串）。返回新生成的 key 数。
// 多实例并发靠 (tenant_id, status) 唯一索引保证每租户只有一把 active：竞争失败的
// 一方 Save 报唯一键冲突，本函数 fail-fast，由启动流程终止实例；重启后走 LoadAll
// 分支重载胜出者的共享 key，绝不吞冲突继续用本地生成的不同 key 签发。
func EnsureActiveKey(ctx context.Context, m *KeyManager, store KeyStore, tenantIDs ...string) (int, error) {
	// 装配入口把持久化 seam 交给 KeyManager：后续新增租户的懒创建也走同一 store。
	m.store = store
	records, err := store.LoadAll(ctx)
	if err != nil {
		return 0, err
	}
	if len(records) > 0 {
		if err := m.ImportKeys(records); err != nil {
			return 0, fmt.Errorf("jwks: import persisted keys: %w", err)
		}
	}
	// 系统环（空串）永远要准备：根 issuer 的 GET /oauth2/jwks 与平台级 token
	// 都走它。只按 knownTenants 初始化会让传入租户列表时漏掉 ""，根 JWKS 500。
	ids := []string{""}
	seen := map[string]bool{"": true}
	for _, tenantID := range tenantIDs {
		if seen[tenantID] {
			continue
		}
		seen[tenantID] = true
		ids = append(ids, tenantID)
	}
	generated := 0
	for _, tenantID := range ids {
		if m.HasActiveKey(tenantID) {
			continue
		}
		if err := m.EnsureTenantKey(ctx, tenantID); err != nil {
			return generated, err
		}
		generated++
	}
	return generated, nil
}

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
type KeyStore interface {
	LoadAll(ctx context.Context) ([]KeyRecord, error)
	// Save 写入/更新一把密钥（按 kid 幂等）。privatePEM 由调用方已加密。
	Save(ctx context.Context, rec KeyRecord, privatePEM string) error
	// RetireOthers 把除 keepKid 外的 active key 标为 retired，保证同时只有一把 active。
	RetireOthers(ctx context.Context, keepKid string) error
}

// GormKeyStore 用同一 DB 持久化 JWKS（跨实例共享）。
type GormKeyStore struct {
	store *db.Store
}

func NewGormKeyStore(store *db.Store) *GormKeyStore { return &GormKeyStore{store: store} }

var _ KeyStore = (*GormKeyStore)(nil)

type keyRow struct {
	Kid        string    `gorm:"column:kid;primaryKey;size:64"`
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
	if err := q.Order("created_at ASC").Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("jwks: load keys: %w", err)
	}
	out := make([]KeyRecord, 0, len(rows))
	for _, row := range rows {
		plain, err := secret.Decrypt(row.PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("jwks: decrypt key %s: %w", row.Kid, err)
		}
		out = append(out, KeyRecord{
			Kid: row.Kid, PrivatePEM: plain, PublicPEM: row.PublicKey,
			Status: row.Status, Version: row.Version,
		})
	}
	return out, nil
}

// Save 按 kid upsert。privatePEM 必须是已加密文本（生产路径由 EnsureActiveKey 加密后传入）。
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
		Kid: rec.Kid, PrivateKey: privatePEM, PublicKey: rec.PublicPEM,
		Algorithm: "RS256", Status: rec.Status, Version: rec.Version,
		CreatedAt: now, UpdatedAt: now,
	}
	// GORM 的 OnConflict 在两种方言均可用；只更新私钥/公钥/状态/版本，不改 created_at。
	err = q.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "kid"}},
		DoUpdates: clause.AssignmentColumns([]string{"private_key", "public_key", "status", "version", "updated_at"}),
	}).Create(&row).Error
	if err != nil {
		return fmt.Errorf("jwks: save key %s: %w", rec.Kid, err)
	}
	return nil
}

// RetireOthers 把除 keepKid 外的 active key 标为 retired。
func (g *GormKeyStore) RetireOthers(ctx context.Context, keepKid string) error {
	spec, err := db.System("jwks-retire")
	if err != nil {
		return err
	}
	q, err := g.store.Query(g.systemCtx(ctx), spec)
	if err != nil {
		return err
	}
	if err := q.Model(&keyRow{}).
		Where("status = ? AND kid <> ?", "active", keepKid).
		Update("status", "retired").Error; err != nil {
		return fmt.Errorf("jwks: retire old keys: %w", err)
	}
	return nil
}

// EnsureActiveKey 是启动期入口：DB 有 active key 则导入共享，否则生成一把并持久化。
// 返回是否新生成（供日志/测试断言）。多个实例并发启动时靠 active 唯一索引保证只有一把
// active：竞争失败的一方 Save 会报唯一键冲突，本函数 fail-fast 并把错误原样上抛，
// 由启动流程终止该实例；重启后再次进入本函数会走 LoadAll 分支重载胜出者的共享 key，
// 绝不吞掉冲突继续用本地生成的不同 key 签发 token。
func EnsureActiveKey(ctx context.Context, m *KeyManager, store KeyStore) (bool, error) {
	records, err := store.LoadAll(ctx)
	if err != nil {
		return false, err
	}
	if len(records) > 0 {
		if err := m.ImportKeys(records); err != nil {
			return false, fmt.Errorf("jwks: import persisted keys: %w", err)
		}
		return false, nil
	}
	kid, err := m.GenerateKey()
	if err != nil {
		return false, err
	}
	rec, err := m.ExportKey(kid)
	if err != nil {
		return false, err
	}
	// 加密私钥后再落库：生产必须配置 IDP_ENCRYPTION_KEY；未配置时 secret.Encrypt
	// 原样返回明文 PEM——本地开发可接受，日志会告警。
	if !secret.Enabled() {
		fmt.Println("WARNING: IDP_ENCRYPTION_KEY not set; JWKS private key stored in plaintext (dev only)")
	}
	enc, err := secret.Encrypt(rec.PrivatePEM)
	if err != nil {
		return false, fmt.Errorf("jwks: encrypt private key: %w", err)
	}
	if err := store.Save(ctx, rec, enc); err != nil {
		return false, fmt.Errorf("jwks: persist generated key %s (another instance may have won the active-key race; restart to reload the shared key): %w", kid, err)
	}
	if err := store.RetireOthers(ctx, kid); err != nil {
		return false, err
	}
	return true, nil
}

package authn

import (
	"context"
	"sync"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// FactorReader 读取用户在权威存储中当前可用的因子。
//
// 它是「可用性」的唯一来源：认证器表里已启用且未撤销的记录才算，
// 待确认（pending）的认证器不能用于普通登录（ADR-0009）。
// 读取失败必须上抛：无法确认用户有哪些因子时不能猜，调用方按 503 fail-closed。
type FactorReader interface {
	Factors(ctx context.Context, tenantID, userID string) (Factors, error)
}

// GormFactorReader 从 users + authenticators 读取因子可用性。
type GormFactorReader struct{ store *db.Store }

func NewGormFactorReader(store *db.Store) *GormFactorReader { return &GormFactorReader{store: store} }

func (r *GormFactorReader) Factors(ctx context.Context, tenantID, userID string) (Factors, error) {
	bound, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return Factors{}, err
	}
	scoped, err := db.QueryTenant(bound, r.store)
	if err != nil {
		return Factors{}, err
	}
	// scoped 是 Query 产出的 clone=2 模板：每次链式调用各自 clone Statement，
	// 租户条件随克隆带过去。绝不能再套 Session{NewDB: true}——那会新建空
	// Statement，把 tenant_id 条件整条丢掉（跨租户读取）。
	var user domain.User
	if err := scoped.
		Select("id", "password_hash", "status").
		First(&user, "id = ?", userID).Error; err != nil {
		return Factors{}, err
	}
	var kinds []string
	if err := scoped.
		Model(&domain.Authenticator{}).
		Where("user_id = ? AND status = ? AND revoked_at IS NULL", userID, domain.AuthenticatorActive).
		Pluck("kind", &kinds).Error; err != nil {
		return Factors{}, err
	}
	f := Factors{Password: user.PasswordHash != ""}
	for _, kind := range kinds {
		switch kind {
		case "totp":
			f.TOTP = true
		case "webauthn":
			f.WebAuthn = true
		}
	}
	return f, nil
}

var _ FactorReader = (*GormFactorReader)(nil)

// MemoryFactorReader 是进程内实现，仅供单测与装配测试。
// 它同样不推断：没有登记过的用户返回空因子集。
type MemoryFactorReader struct {
	mu      sync.RWMutex
	factors map[string]Factors
}

func NewMemoryFactorReader() *MemoryFactorReader {
	return &MemoryFactorReader{factors: map[string]Factors{}}
}

// Set 登记一个用户的可用因子（测试夹具用）。
func (r *MemoryFactorReader) Set(tenantID, userID string, f Factors) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.factors[tenantID+":"+userID] = f
}

func (r *MemoryFactorReader) Factors(_ context.Context, tenantID, userID string) (Factors, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.factors[tenantID+":"+userID], nil
}

var _ FactorReader = (*MemoryFactorReader)(nil)

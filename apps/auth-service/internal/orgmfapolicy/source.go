// Package orgmfapolicy 把「用户所属组织的 MFA 加强要求」收成一个只读深模块。
//
// 组织策略精确生效、不继承父组织：成员同时属于多个组织时，任一组织要求 MFA
// 即要求 MFA，允许因子取交集。交集为空是配置冲突，调用方必须 fail-closed。
// 本模块不缓存：admin 侧写入后下一次登录即读到新策略。
package orgmfapolicy

import (
	"context"
	"errors"
	"sync"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// Policy 是聚合后的组织级 MFA 要求。AllowedFactors 永不为空；
// 无成员关系时返回默认基线（不加强）。
type Policy struct {
	RequireMFA     bool
	AllowedFactors []string
}

// Default 返回不加强的基线。
func Default() Policy {
	return Policy{
		RequireMFA:     false,
		AllowedFactors: []string{domain.OrgMFAFactorTOTP, domain.OrgMFAFactorWebAuthn},
	}
}

// ErrPolicyConflict 表示多个组织的允许因子交集为空，无法确认可用的认证方式。
var ErrPolicyConflict = errors.New("orgmfapolicy: allowed factors conflict")

// Reader 是唯一外部接口：调用方只传 tenant/user，不接触组织表与成员表。
// 读取失败必须上抛，不能猜「没有加强」。
type Reader interface {
	ForUser(ctx context.Context, tenantID, userID string) (Policy, error)
}

// GormReader 从 user_orgs + orgs 读取生效成员关系下的组织策略。
type GormReader struct{ store *db.Store }

func NewGormReader(store *db.Store) *GormReader { return &GormReader{store: store} }

func (r *GormReader) ForUser(ctx context.Context, tenantID, userID string) (Policy, error) {
	bound, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return Policy{}, err
	}
	// JOIN 后 orgs 与 user_orgs 都有 tenant_id：表限定必须由 TenantOf 从结构上
	// 生成，否则 "tenant_id = ?" 会歧义。返回句柄已是 clone=2 模板，
	// 调用方不能再套 Session{NewDB: true}，否则条件被整条丢弃。
	spec, err := db.TenantOf(bound, "orgs")
	if err != nil {
		return Policy{}, err
	}
	scoped, err := r.store.Query(bound, spec)
	if err != nil {
		return Policy{}, err
	}
	var rows []struct {
		MFAPolicy string `gorm:"column:mfa_policy"`
	}
	err = scoped.
		Table("orgs").
		Select("orgs.mfa_policy").
		Joins("JOIN user_orgs ON user_orgs.org_id = orgs.id AND user_orgs.tenant_id = orgs.tenant_id").
		Where("user_orgs.user_id = ? AND user_orgs.ended_at IS NULL AND user_orgs.status = ?", userID, domain.MembershipActive).
		Where("orgs.deleted_at IS NULL").
		Find(&rows).Error
	if err != nil {
		return Policy{}, err
	}
	if len(rows) == 0 {
		return Default(), nil
	}
	return aggregate(rows)
}

// aggregate 把多行组织策略合成单一结果：RequireMFA 取或，AllowedFactors 取交。
func aggregate(rows []struct {
	MFAPolicy string `gorm:"column:mfa_policy"`
}) (Policy, error) {
	out := Default()
	out.RequireMFA = false
	allowed := []string{domain.OrgMFAFactorTOTP, domain.OrgMFAFactorWebAuthn}
	for _, row := range rows {
		p, err := domain.ParseOrgMFAPolicy(row.MFAPolicy)
		if err != nil {
			return Policy{}, err
		}
		if p.RequireMFA {
			out.RequireMFA = true
		}
		allowed = domain.IntersectAllowedFactors(allowed, p.AllowedFactors)
	}
	if len(allowed) == 0 {
		return Policy{}, ErrPolicyConflict
	}
	out.AllowedFactors = allowed
	return out, nil
}

var _ Reader = (*GormReader)(nil)

// MemoryReader 是进程内实现，仅供单测与装配测试。
type MemoryReader struct {
	mu      sync.RWMutex
	byKey   map[string]Policy
}

func NewMemoryReader() *MemoryReader {
	return &MemoryReader{byKey: map[string]Policy{}}
}

func (r *MemoryReader) Set(tenantID, userID string, p Policy) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.byKey[tenantID+":"+userID] = p
}

func (r *MemoryReader) ForUser(_ context.Context, tenantID, userID string) (Policy, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.byKey[tenantID+":"+userID]
	if !ok {
		return Default(), nil
	}
	return p, nil
}

var _ Reader = (*MemoryReader)(nil)

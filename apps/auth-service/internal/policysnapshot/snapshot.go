// Package policysnapshot 是 auth-service 的进程内策略快照。
//
// 设计边界（ARCHITECTURE §3：auth-service 负责认证鉴权）：
//   - 策略（role_bindings / role_permissions / roles / orgs / abac_policies）
//     从 DB 加载到进程内 Casbin Enforcer，所有资源鉴权在 auth-service 判定。
//   - 用户启用状态不在策略快照内，仍走 StateReader 的 DB 直读，保留
//     「停用立即生效」这一已端到端验证的安全保证。
//   - admin / 其他 app 经 gRPC Authorize 把 token + resource + action 交给本
//     module；身份只从 token 解析，调用方无法伪造 userID。
//   - 每次判定校验主库权威版本；一致视图加载，MQ/TTL 仅加速重载。
package policysnapshot

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
	iamrbac "github.com/iam-platform/iam/packages/go/rbac"
)

// Checker 是鉴权判定的最小 seam，由 rbac.Enforcer 实现。
type Checker interface {
	CheckWithAttributes(ctx context.Context, tenantID, subject, orgID, resource, action string, attrs map[string]any) (bool, error)
	// Evaluate 在同一快照视图上给出决策、角色与实际加载版本。
	// Checker 的实现必须声明它；Snapshot 不再做匿名断言或降级贴标签。
	Evaluate(ctx context.Context, tenantID, subject, orgID, resource, action string, attrs map[string]any) (iamrbac.Decision, error)
	// AllRolesForSubject 按 userID 返回全部角色（含组织级绑定），不经过 Casbin
	// 组织作用域——ValidateToken 的角色来源必须是它。
	AllRolesForSubject(ctx context.Context, tenantID, subject string) ([]string, error)
	// PermissionsForSubject 返回主体经角色获得的 allow 权限码，供 OAuth
	// 授权面（scope 交集签发）使用。
	PermissionsForSubject(ctx context.Context, tenantID, subject string) ([]string, error)
	Invalidate(tenantID string)
	EnsureLoaded(ctx context.Context, tenantID string) error
	LoadedTenants() []string
}

// Snapshot 持有 Enforcer，并补一层按租户的并发失效协调。
// Enforcer 自身已带 TTL 与快照缓存，这里不做第二层策略缓存（单一真相源）。
type Snapshot struct {
	checker Checker
}

// New 用给定 checker 构造快照；checker 由构造期注入，nil 属装配错误。
func New(checker Checker) *Snapshot {
	if checker == nil {
		panic("policysnapshot: checker is required")
	}
	return &Snapshot{checker: checker}
}

// NewWithStore 是生产构造器：用共享的 rbac.Enforcer + 本服务的只读策略源。
func NewWithStore(store iamrbac.PolicyStore, ttl time.Duration) *Snapshot {
	return New(iamrbac.NewWithTTL(store, ttl))
}

// bindTenant 是每个 Snapshot 入口的统一可信编排点：下层 GormSource 仍保留
// 租户隔离检查，但不再要求调用者自己记得 WithTenant。
func bindTenant(ctx context.Context, tenantID string) (context.Context, error) {
	bound, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("policysnapshot: %w", err)
	}
	return bound, nil
}

// Check 执行资源鉴权；任何错误都 fail-closed 返回 503。
func (s *Snapshot) Check(ctx context.Context, tenantID, subject, orgID, resource, action string, attrs map[string]any) (bool, error) {
	if s == nil || s.checker == nil {
		return false, unavailable()
	}
	if tenantID == "" || subject == "" || resource == "" || action == "" {
		return false, unavailable()
	}
	bound, err := bindTenant(ctx, tenantID)
	if err != nil {
		return false, unavailable()
	}
	allowed, err := s.checker.CheckWithAttributes(bound, tenantID, subject, orgID, resource, action, attrs)
	if err != nil {
		return false, unavailable()
	}
	return allowed, nil
}

// RolesFor 返回用户的全部角色（含组织级绑定，来自同一份策略快照）。
// 角色查询失败返回精确 503，绝不降级为空角色——空角色是合法结果，与失败严格区分。
func (s *Snapshot) RolesFor(ctx context.Context, tenantID, subject string) ([]string, error) {
	if s == nil || s.checker == nil || tenantID == "" || subject == "" {
		return nil, unavailable()
	}
	bound, err := bindTenant(ctx, tenantID)
	if err != nil {
		return nil, unavailable()
	}
	roles, err := s.checker.AllRolesForSubject(bound, tenantID, subject)
	if err != nil {
		return nil, unavailable()
	}
	return roles, nil
}

// PermissionsFor 返回主体的权限码全集。查询失败返回精确 503，绝不降级成
// 空集合——空集合是合法的「没有任何权限」，与存储/快照不可用严格区分。
func (s *Snapshot) PermissionsFor(ctx context.Context, tenantID, subject string) ([]string, error) {
	if s == nil || s.checker == nil || tenantID == "" || subject == "" {
		return nil, unavailable()
	}
	bound, err := bindTenant(ctx, tenantID)
	if err != nil {
		return nil, unavailable()
	}
	codes, err := s.checker.PermissionsForSubject(bound, tenantID, subject)
	if err != nil {
		return nil, unavailable()
	}
	return codes, nil
}

// Invalidate 供 MQ policy.changed 消费者调用，清指定租户的策略快照。
func (s *Snapshot) Invalidate(tenantID string) {
	if s != nil && s.checker != nil {
		s.checker.Invalidate(tenantID)
	}
}

// WarmUp 在启动期按已知租户加载策略快照：首请求不再承担全量加载延迟，
// 策略表不可用时启动期就能暴露问题（fail-closed）。
func (s *Snapshot) WarmUp(ctx context.Context, tenantIDs []string) error {
	if s == nil || s.checker == nil {
		return unavailable()
	}
	for _, tenantID := range tenantIDs {
		bound, err := bindTenant(ctx, tenantID)
		if err != nil {
			return fmt.Errorf("warm up tenant %s: %w", tenantID, err)
		}
		if err := s.checker.EnsureLoaded(bound, tenantID); err != nil {
			return fmt.Errorf("warm up tenant %s: %w", tenantID, err)
		}
	}
	return nil
}

// EnsureLoaded 显式加载单个租户快照（对账重载用）。
func (s *Snapshot) EnsureLoaded(ctx context.Context, tenantID string) error {
	if s == nil || s.checker == nil {
		return unavailable()
	}
	bound, err := bindTenant(ctx, tenantID)
	if err != nil {
		return err
	}
	return s.checker.EnsureLoaded(bound, tenantID)
}

// LoadedTenants 返回已缓存快照的租户 ID，供定时对账使用。
func (s *Snapshot) LoadedTenants() []string {
	if s == nil || s.checker == nil {
		return nil
	}
	return s.checker.LoadedTenants()
}

func unavailable() error {
	return &response.APIError{
		HTTPStatus: http.StatusServiceUnavailable,
		Code:       response.CodeStateUnavailable,
		Message:    "policy snapshot unavailable",
	}
}

// Evaluate 返回同一快照视图下的决策、角色与实际版本。
// Checker interface 已声明该能力，装配期就能发现缺失的 adapter；这里不保留
// 运行时匿名断言，也不允许调用方用准入时的版本给新决策贴标签（ADR-0011）。
func (s *Snapshot) Evaluate(ctx context.Context, tenantID, subject, orgID, resource, action string, attrs map[string]any) (iamrbac.Decision, error) {
	if s == nil || s.checker == nil || tenantID == "" || subject == "" || resource == "" || action == "" {
		return iamrbac.Decision{}, unavailable()
	}
	bound, err := bindTenant(ctx, tenantID)
	if err != nil {
		return iamrbac.Decision{}, unavailable()
	}
	decision, err := s.checker.Evaluate(bound, tenantID, subject, orgID, resource, action, attrs)
	if err != nil {
		return iamrbac.Decision{}, unavailable()
	}
	return decision, nil
}

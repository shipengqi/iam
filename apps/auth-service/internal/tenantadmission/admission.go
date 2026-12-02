// Package tenantadmission 把地域判定、配置新鲜度、变更失效与 fail-closed 错误语义
// 收进一个 deep module。对认证入口只暴露一条 seam：Admit(ctx, tenantID)。
//
// 契约：调用方拿到 *Admission 才继续；任何错误都必须原样上抛，
// 禁止回退默认配置放行。错误一律为精确 *response.APIError，可被 response.Fail 映射。
package tenantadmission

import (
	"context"

	"github.com/iam-platform/iam/packages/go/domain"
)

// TenantAdmission 是租户准入的唯一外部 seam。
//
// 契约（已写入 interface 文档并由测试守护）：
//  1. 调用方唯一需要做的是 Admit(ctx, tenantID)，然后：
//     err != nil -> 立即、原样向上传播该错误，禁止降级、禁止用默认配置继续；
//     err == nil -> 使用返回的 *Admission，无需再做任何地域/新鲜度判断。
//  2. 拒绝错误一律是 fail-closed：地域不符 = Forbidden(403)；
//     无法确认可信状态 = Unavailable(503)。二者都不可降级。
//  3. Admission 是值对象，一旦返回即代表「已准入」；
//     它内部不含任何 error，调用方不可能从它身上读出「可降级配置」。
//
// 这是 deep module：小 interface，背后藏着地域判定 + 缓存新鲜度 + 变更失效 +
// 统一错误语义四项行为。
type TenantAdmission interface {
	// Admit 完成一次准入决策：新鲜度保证 -> 地域判定 -> 生成已准入上下文。
	// tenantID 为空串表示无租户上下文：返回 ErrTenantRequired 拒绝，不查库、不放行。
	//
	// PolicyVersion 归一化是本 interface 的契约一部分：DB 中 0（未初始化）一律
	// 归一化为 DefaultPolicyVersion(1) 后才出现在 *Admission 上。归一化只在
	// 实现内部发生一次，调用方不得再对 0 做任何补丁，也不需要第二个读取入口。
	Admit(ctx context.Context, tenantID string) (*Admission, error)

	// Invalidate 供变更失效使用（装配期/MQ 消费者调用；当前 auth 无 MQ 消费者）。
	// 注意：这是 module 的运维接口，认证入口不应调用它。
	Invalidate(tenantID string)
}

// Admission 是「已通过准入」的租户上下文。
// 一旦构造成功即代表：配置已加载、缓存新鲜、地域已校验通过。
// 调用方拿到后直接读取即可，不需要也不允许再做降级判断。
type Admission struct {
	cfg     domain.TenantConfig
	region  string
	version int64
}

// NewAdmission 从已准入的快照构造值对象。
// 生产路径由 Service.Admit 调用；测试用它注入已准入配置。
func NewAdmission(cfg domain.TenantConfig, region string, version int64) *Admission {
	return &Admission{cfg: cfg, region: region, version: version}
}

// MustAdmission 是装配期守卫：nil 依赖属程序员写错，不是运行期可恢复条件，
// 因此在构造函数里立即 panic（沿用 federation: session issuer is required 的既有风格）。
//
// 各 module 构造函数必须经过它，从而在结构上消除「准入可选 → 每处自决降级」的形状：
// 只要实例存在，admission 一定非 nil，调用点没有 if 分支可写。
func MustAdmission(a TenantAdmission) TenantAdmission {
	if a == nil {
		panic("tenantadmission: admission is required")
	}
	return a
}

// Config 返回已准入的租户配置。
func (a *Admission) Config() domain.TenantConfig { return a.cfg }

// CustomClaims 返回已准入配置派生的自定义声明。
// 这是 OIDC 自定义声明的唯一读取入口：不再有独立的 ClaimsProvider。
func (a *Admission) CustomClaims() map[string]string { return a.cfg.Auth.CustomClaims }

// PolicyVersion 返回准入时使用的策略版本。
func (a *Admission) PolicyVersion() int64 { return a.version }

// Region 返回准入时确认的租户地域。
func (a *Admission) Region() string { return a.region }

// TenantSnapshot 是数据源返回的完整快照：配置 + 地域 + 版本 + 生命周期状态。
// 它只描述「读到了什么」，不含任何准入决策；状态由 Service 统一判定。
type TenantSnapshot struct {
	Config        domain.TenantConfig
	Region        string
	PolicyVersion int64
	Status        string
}

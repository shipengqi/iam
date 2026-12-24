// Package identity 把「token → 已绑定、已准入、状态有效的认证事实」收进一个 seam。
//
// 调用方只需给出 token 与请求声明的目标租户，模块负责：验签、按错误分类原因码、
// 租户绑定、租户准入、用户账号状态，以及区分「身份所属域」与「目标租户」。
// RPC / HTTP 端点只把结果映射成各自的响应，不再各自解释验签错误文本或租户语义。
package identity

import (
	"context"
	"errors"
	"strings"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// 原因码与 ValidateToken.error_code / Authorize.error_code 同源。
// 这里定义一次，调用端通过常量别名对外暴露，避免第二个字符串真相源。
const (
	ReasonTokenMissing     = "TOKEN_MISSING"
	ReasonTokenInvalid     = "TOKEN_INVALID"
	ReasonTokenExpired     = "TOKEN_EXPIRED"
	ReasonTokenRevoked     = "TOKEN_REVOKED"
	ReasonTenantMissing    = "TENANT_MISSING"
	ReasonTenantMismatch   = "TENANT_MISMATCH"
	ReasonUserDisabled     = "USER_DISABLED"
	ReasonStateUnavailable = tenantadmission.CodeStateUnavailable
)

// Verifier 验签端口。不同端点用不同 adapter 绑定 audience；
// 例如资源端点用 KeyManager.VerifyToken，userinfo 用 VerifyAccessToken。
type Verifier interface {
	VerifyToken(ctx context.Context, token string) (oidc.TokenClaims, error)
}

// StateReader 只读取用户账号启用状态；策略快照不属于本模块。
type StateReader interface {
	UserActive(ctx context.Context, tenantID, userID string) (bool, error)
}

// Resolved 是一次成功解析后可供调用方使用的全部事实。
//
// TenantID 是已绑定、已准入的身份所属域；TargetTenant 是请求声明的目标租户。
// 两者不同是合法事实（平台跨租户管理），由调用方按自身协议决定是否拒绝。
// ActorTypeFor 是 actor 类型的唯一判定口径：显式 claim 优先，
// 否则按 svc_ subject 前缀推断（兼容旧 token 未带 actor_type 的情况）。
func ActorTypeFor(claims oidc.TokenClaims) string {
	if claims.ActorType == "service" || strings.HasPrefix(claims.Subject, "svc_") {
		return "service"
	}
	return "user"
}

type Resolved struct {
	Claims   oidc.TokenClaims
	TenantID string
	// TenantCtx 已经完成 db.BindTenant，下层不得再用原始 ctx 定位租户。
	TenantCtx context.Context
	Admission *tenantadmission.Admission
	// TargetTenant 是请求声明的目标租户；未声明时等于 TenantID。
	TargetTenant  string
	TargetDiffers bool
	// Bound 表示 db.BindTenant 已成功。只有 Bound && TargetDiffers 才允许
	// 调用方把 TENANT_MISMATCH 当作「跨租户平台目标」继续；绑定失败时
	// 同一个原因码必须按拒绝处理，不能带着未绑定的 context 向下走。
	Bound bool
}

// Resolver 是 identity 模块的唯一实现。
type Resolver struct {
	verifier  Verifier
	states    StateReader
	admission tenantadmission.TenantAdmission
}

// Deps 是模块构造期 interface。states 可为 nil（旧装配不做账号状态直读），
// admission 与 verifier 必须显式提供。
type Deps struct {
	Verifier  Verifier
	States    StateReader
	Admission tenantadmission.TenantAdmission
}

func New(deps Deps) *Resolver {
	if deps.Admission == nil {
		panic("identity: admission is required")
	}
	return &Resolver{
		verifier: deps.Verifier, states: deps.States,
		admission: tenantadmission.MustAdmission(deps.Admission),
	}
}

// Resolve 返回 (事实, 原因码, 底层错误)。
//
// 契约：
//   - reasonCode 非空即拒绝，调用方必须用原因码映射响应，不得再解析错误文本；
//   - error 只在存在底层故障时携带原错误供日志使用，不参与响应判定；
//   - reasonCode == ReasonTenantMismatch 且 Resolved.TargetDiffers && Resolved.Bound
//     表示「请求目标与身份所属域不同」；平台授权端点可以据此走跨租户路径，
//     绑定失败的 mismatch（Bound=false）与其他端点一律按普通拒绝处理。
func (r *Resolver) Resolve(ctx context.Context, token, requestedTenant string) (Resolved, string, error) {
	if r == nil || r.verifier == nil || strings.TrimSpace(token) == "" {
		return Resolved{}, ReasonTokenMissing, nil
	}
	claims, err := r.verifier.VerifyToken(ctx, token)
	if err != nil {
		return Resolved{}, ReasonForVerifyError(err), err
	}
	return r.ResolveClaims(ctx, claims, requestedTenant)
}

// ResolveClaims 在已完成验签的 TokenClaims 上执行租户绑定、准入与账号启用检查。
// 供 HTTP /oauth2/authorize-check 复用同一次验签结果，消除重复 RSA 验签与临时 Resolver 分配。
func (r *Resolver) ResolveClaims(ctx context.Context, claims oidc.TokenClaims, requestedTenant string) (Resolved, string, error) {
	if r == nil {
		return Resolved{}, ReasonStateUnavailable, nil
	}

	identityTenant := claims.TenantID
	requested := strings.TrimSpace(requestedTenant)
	// 与 ValidateToken 既有语义一致：claims 缺 tid 但请求声明了租户时，
	// 以请求声明补齐身份所属域；两者都非空且不同才算目标租户不同。
	tenantID := identityTenant
	if tenantID == "" {
		tenantID = requested
	}
	targetDiffers := identityTenant != "" && requested != "" && identityTenant != requested
	target := requested
	if target == "" {
		target = identityTenant
	}
	partial := Resolved{
		Claims: claims, TenantID: tenantID, TargetTenant: target, TargetDiffers: targetDiffers,
	}
	if tenantID == "" || claims.Subject == "" {
		return partial, ReasonTenantMissing, nil
	}

	// 唯一可信边界：租户绑定只能在这里发生，声明值不能覆盖已有 context。
	bound, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return partial, ReasonTenantMismatch, err
	}
	partial.TenantCtx = bound
	partial.Bound = true

	adm, err := r.admission.Admit(bound, tenantID)
	if err != nil {
		return partial, tenantadmission.GRPCCodeFor(err), err
	}
	partial.Admission = adm

	// 机器主体不在 users 表，跳过用户 active 查询；其余认证事实（验签、租户绑定、
	// 准入、撤销/门禁）不因此放宽。
	if r.states != nil && ActorTypeFor(claims) != "service" {
		active, err := r.states.UserActive(bound, tenantID, claims.Subject)
		if err != nil {
			return partial, ReasonStateUnavailable, err
		}
		if !active {
			return partial, ReasonUserDisabled, nil
		}
	}

	// 目标租户不同是调用方语义：本模块先给出完整事实，再把它作为原因码返回，
	// 让平台授权路径能继续使用已绑定的身份域继续判定。
	if targetDiffers {
		return partial, ReasonTenantMismatch, nil
	}
	return partial, "", nil
}

// ReasonForVerifyError 是验签错误到原因码的唯一分类入口（全哨兵匹配，不嗅探文本）。
func ReasonForVerifyError(err error) string {
	switch {
	case errors.Is(err, oidc.ErrAccountDisabled):
		return ReasonUserDisabled
	case errors.Is(err, oidc.ErrTokenRevoked):
		return ReasonTokenRevoked
	case errors.Is(err, oidc.ErrRevocationUnavailable):
		return ReasonStateUnavailable
	case errors.Is(err, oidc.ErrTokenExpired):
		return ReasonTokenExpired
	default:
		return ReasonTokenInvalid
	}
}

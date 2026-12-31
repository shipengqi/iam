// Package authz owns token introspection and authorization for all transports.
package authz

import (
	"context"
	"log/slog"
	"slices"
	"strings"

	"github.com/iam-platform/iam/apps/auth-service/internal/identity"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/scopecheck"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/platform/admincontract"
	"github.com/iam-platform/iam/packages/go/platform/platformauth"
	"github.com/iam-platform/iam/packages/go/rbac"
)

const (
	CodeValidation        = "VALIDATION_ERROR"
	CodeScopeInsufficient = "SCOPE_INSUFFICIENT"
	CodeAudienceDenied    = "AUDIENCE_DENIED"
	CodeDPoPInvalid       = "invalid_dpop_proof"
)

// Resource is the default, fail-closed mode. Only trusted management adapters
// may select Management; it pins verification to iam-admin and permits grants.
type Mode uint8

const (
	Resource Mode = iota
	Management
)

// TokenInput includes the authenticated resource server's tenant and audience
// registration. No caller supplies preverified claims or a subject.
type TokenInput struct {
	Token, TenantID           string
	Mode                      Mode
	Audience                  string
	AllowedAudiences          []string
	DPoP, DPoPMethod, DPoPURL string
}

type Request struct {
	TokenInput
	Resource, Action, OrgID              string
	PermissionResource, PermissionAction string
	Attrs                                map[string]string
}

type Result struct {
	Allowed                                                  bool
	UserID, TenantID, IdentityTenantID, ActorType, ErrorCode string
	Roles                                                    []string
	PolicyVersion                                            int64
	PlatformAuthority, PlatformSuperadmin                    bool
}

type Inspection struct {
	Claims    oidc.TokenClaims
	ErrorCode string
	Cause     error
}

type Verifier interface {
	VerifyAccessTokenAnyAudience(context.Context, string) (oidc.TokenClaims, error)
}

type Policies interface {
	Evaluate(context.Context, string, string, string, string, string, map[string]any) (rbac.Decision, error)
}

type Platform interface {
	Authorize(context.Context, string, string, string, string) (platformauth.Authority, error)
}

type Deps struct {
	Verifier  Verifier
	States    identity.StateReader
	Admission tenantadmission.TenantAdmission
	Policies  Policies
	Platform  Platform
	DPoP      DPoPVerifier
}

type Module struct {
	verifier Verifier
	identity *identity.Resolver
	policies Policies
	platform Platform
	dpop     DPoPVerifier
}

func New(deps Deps) *Module {
	if deps.Verifier == nil || deps.Admission == nil || deps.Policies == nil || deps.Platform == nil {
		panic("authz: incomplete decision dependencies")
	}
	return &Module{verifier: deps.Verifier,
		identity: identity.New(identity.Deps{States: deps.States, Admission: deps.Admission}),
		policies: deps.Policies, platform: deps.Platform, dpop: deps.DPoP}
}

// resolve verifies once, then binds audience, proof, tenant and live state.
// Resource requests cannot enter the cross-tenant platform grant path.
func (s *Module) resolve(ctx context.Context, in TokenInput) (identity.Resolved, string, error) {
	if strings.TrimSpace(in.Token) == "" {
		return identity.Resolved{}, identity.ReasonTokenMissing, nil
	}
	allowed := in.AllowedAudiences
	if in.Mode == Management {
		allowed = []string{oidc.AdminAudience}
	} else if in.Mode != Resource || in.TenantID == "" || len(allowed) == 0 {
		return identity.Resolved{}, CodeAudienceDenied, nil
	}
	if in.Audience != "" {
		if !slices.Contains(allowed, in.Audience) {
			return identity.Resolved{}, CodeAudienceDenied, nil
		}
		allowed = []string{in.Audience}
	}
	claims, err := s.verifier.VerifyAccessTokenAnyAudience(ctx, in.Token)
	if err != nil {
		return identity.Resolved{}, identity.ReasonForVerifyError(err), err
	}
	audiences := claims.Audiences
	if len(audiences) == 0 && claims.Audience != "" {
		audiences = []string{claims.Audience}
	}
	if !AudienceInScope(allowed, audiences) {
		return identity.Resolved{}, identity.ReasonTokenInvalid, nil
	}
	if in.Mode == Resource && claims.TenantID != in.TenantID {
		return identity.Resolved{}, identity.ReasonTenantMismatch, nil
	}
	if err := VerifyDPoPBinding(ctx, s.dpop, claims.CNFJKT, in.DPoP, in.DPoPMethod, in.DPoPURL, in.Token); err != nil {
		return identity.Resolved{}, CodeDPoPInvalid, err
	}
	return s.identity.ResolveClaims(ctx, claims, in.TenantID)
}

func AudienceInScope(registered, audiences []string) bool {
	for _, audience := range audiences {
		if slices.Contains(registered, audience) {
			return true
		}
	}
	return false
}

// Introspect checks token validity and live identity state, without evaluating
// resource permissions. It always applies resource mode and tenant isolation.
func (s *Module) Introspect(ctx context.Context, in TokenInput) Inspection {
	in.Mode = Resource
	resolved, reason, cause := s.resolve(ctx, in)
	if reason != "" {
		return Inspection{ErrorCode: reason, Cause: cause}
	}
	return Inspection{Claims: resolved.Claims}
}

// Authorize applies scope and the current policy snapshot. Only management
// requests may use platform grants or skip business scope coverage.
func (s *Module) Authorize(ctx context.Context, req Request) Result {
	if req.Mode == Resource && req.Audience == "" {
		req.Audience = strings.TrimSpace(req.Resource)
	}
	deny := func(code string) Result {
		return Result{Allowed: false, ErrorCode: code}
	}
	if strings.TrimSpace(req.Token) == "" {
		return deny(identity.ReasonTokenMissing)
	}
	if strings.TrimSpace(req.Resource) == "" || strings.TrimSpace(req.Action) == "" {
		return deny(CodeValidation)
	}

	resolved, reason, cause := s.resolve(ctx, req.TokenInput)
	// 目标租户与身份所属域不同且已完成租户绑定时，identity 返回 ReasonTenantMismatch，
	// 但事实是完整的。只有平台授权路径可以带着这个事实继续；绑定失败的 mismatch
	// 与其余路径一律按拒绝处理，不能带着未绑定的 context 调平台 checker。
	crossTenant := reason == identity.ReasonTenantMismatch && resolved.TargetDiffers && resolved.Bound
	if reason != "" && !crossTenant {
		if cause != nil {
			slog.Debug("authorize: resolution denied", "reason", reason, "error", cause)
		}
		return deny(reason)
	}
	tenantID := resolved.Claims.TenantID
	if tenantID == "" {
		return deny(identity.ReasonTenantMissing)
	}
	targetTenant := resolved.TargetTenant
	ctx = resolved.TenantCtx

	// Platform grants never come from ordinary role names or JWT claims.
	// 平台身份域的操作者可以管理另一目标租户：目标租户是授权作用对象，
	// 不是身份所属域；这条路径不得被上面的 mismatch 拒绝吞掉。
	if req.Mode == Management {
		capability := "tenant.manage"
		if targetTenant == tenantID && !strings.HasPrefix(req.Resource, "/api/v1/tenants") {
			capability = "platform.manage"
		}
		grantTarget := targetTenant
		if req.Resource == "/api/v1/tenants" {
			grantTarget = ""
		}
		authority, perr := s.platform.Authorize(ctx, tenantID, resolved.Claims.Subject, grantTarget, capability)
		if perr != nil {
			return deny(identity.ReasonStateUnavailable)
		}
		if authority.Platform {
			return Result{
				Allowed: authority.Allowed, UserID: resolved.Claims.Subject,
				TenantID: targetTenant, IdentityTenantID: tenantID,
				PlatformAuthority: authority.Allowed, PlatformSuperadmin: authority.Superadmin,
				PolicyVersion: resolved.Admission.PolicyVersion(),
				ActorType:     identity.ActorTypeFor(resolved.Claims),
			}
		}
	}
	if targetTenant != tenantID {
		return deny(identity.ReasonTenantMismatch)
	}
	// 平台级租户管理端点不接受业务角色；契约声明为 tenant scope 的自助路由
	// （当前 /tenants/me/config）仍走正常策略判定，否则业务管理员永远无法配置。
	if req.Mode == Management && strings.HasPrefix(req.Resource, "/api/v1/tenants") &&
		!admincontract.TenantScopedPath(req.Resource) {
		return Result{
			UserID: resolved.Claims.Subject, TenantID: tenantID, IdentityTenantID: tenantID,
			ActorType: identity.ActorTypeFor(resolved.Claims),
		}
	}

	// 策略快照是判定与版本的唯一来源；构造期保证装配，
	// 绝不降级用 RolesFor + Check + 准入时的旧 policy_version 贴标签。
	attrs := make(map[string]any, len(req.Attrs))
	for key, value := range req.Attrs {
		attrs[key] = value
	}
	// 策略对象是语义权限码，transport path 只用于平台授权分支。
	// 语义坐标走显式字段；attrs 只承载 ABAC 属性，其中的同名旧 key 一律忽略，
	// 否则调用方可以用属性覆盖授权主键。
	resource := req.Resource
	action := strings.ToLower(req.Action)
	if code := strings.TrimSpace(req.PermissionResource); code != "" {
		resource = code
	}
	if semantic := strings.TrimSpace(req.PermissionAction); semantic != "" {
		action = semantic
	}
	// OAuth 授权面：只有可信受众为 IAM 管理面（iam-admin）的 token 由管理面
	// RBAC 直接判定；业务资源 token（含 iam-userinfo 与自定义资源受众）一律
	// 要求 scope 覆盖请求坐标。不能按「scope 里有没有业务码」区分管理面：
	// 业务 token 可能只申请 openid，或业务 scope 在 Narrow 后全部被裁掉。
	if req.Mode != Management &&
		!scopecheck.Covers(resolved.Claims.Scope, resource, action) {
		return Result{
			Allowed: false, UserID: resolved.Claims.Subject, TenantID: tenantID,
			IdentityTenantID: tenantID, ErrorCode: CodeScopeInsufficient,
			ActorType: identity.ActorTypeFor(resolved.Claims),
		}
	}
	decision, err := s.policies.Evaluate(ctx, tenantID, resolved.Claims.Subject,
		req.OrgID, resource, action, attrs)
	if err != nil {
		slog.Error("authorize: policy evaluation failed", "error", err,
			"tenant", tenantID, "user", resolved.Claims.Subject)
		return deny(identity.ReasonStateUnavailable)
	}
	return Result{
		Allowed: decision.Allowed, UserID: resolved.Claims.Subject,
		TenantID: tenantID, IdentityTenantID: tenantID,
		PolicyVersion: decision.Version, Roles: decision.Roles,
		ActorType: identity.ActorTypeFor(resolved.Claims),
	}
}

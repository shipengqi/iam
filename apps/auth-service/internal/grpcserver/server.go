// Package grpcserver 暴露 auth-service 的权威校验能力供内部服务同步调用。
// 管理面不得直接读取 auth-service 的表，必须经由本服务。
package grpcserver

import (
	"context"
	"errors"
	"log/slog"
	"strings"

	"github.com/iam-platform/iam/packages/go/platform/admincontract"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	"github.com/iam-platform/iam/packages/go/platform/platformauth"

	"github.com/iam-platform/iam/apps/auth-service/internal/identity"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/scopecheck"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"github.com/iam-platform/iam/packages/go/rbac"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// 校验失败原因码，写入 ValidateTokenResponse.error_code 供调用方区分处理。
const (
	// 原因码的唯一真相源在 identity；这里只是本 RPC 的对外契约别名。
	CodeTokenMissing         = identity.ReasonTokenMissing
	CodeTokenInvalid         = identity.ReasonTokenInvalid
	CodeTokenExpired         = identity.ReasonTokenExpired
	CodeTokenRevoked         = identity.ReasonTokenRevoked
	CodeTenantMissing        = identity.ReasonTenantMissing
	CodeTenantMismatch       = identity.ReasonTenantMismatch
	CodeUserDisabled         = identity.ReasonUserDisabled
	CodeStateUnavailable     = identity.ReasonStateUnavailable
	CodeTenantRegionMismatch = tenantadmission.CodeTenantRegionMismatch
	CodeTenantDisabled       = tenantadmission.CodeTenantDisabled
	CodeTenantDeleted        = tenantadmission.CodeTenantDeleted
	CodeTenantNotFound       = tenantadmission.CodeTenantNotFound
	CodeSessionNotFound      = "SESSION_NOT_FOUND"
	CodeValidation           = "VALIDATION_ERROR"
	// CodeScopeInsufficient 是 OAuth 授权面拒绝，与 RBAC 的策略拒绝区分：
	// 前者表示 token 的 scope 从未覆盖该语义坐标，后者表示主体角色不允许。
	CodeScopeInsufficient = "SCOPE_INSUFFICIENT"
)

// CodeSuperAdminRole is a legacy business label, never platform authority.
const CodeSuperAdminRole = "superadmin"

// TokenVerifier 校验 JWT 签名与有效期，由 oidc.KeyManager 实现。
type TokenVerifier interface {
	VerifyToken(ctx context.Context, token string) (oidc.TokenClaims, error)
}

// SessionStore 只需按公开句柄读取会话，由 sso.RedisStore 实现。
// 资源端只持有 token 的 sid（公开句柄），不持有 iam_sso Cookie 的口令。
type SessionStore interface {
	GetByHandle(ctx context.Context, tenantID, handle string) (*sso.Session, error)
}

// StateReader 提供权威状态：用户是否启用、实时角色。
// 实现必须遵守租户隔离约束（经 db.Store.Scoped 访问）。
//
// 刻意不包含 policy_version：它是租户配置的一部分，唯一来源是
// tenantadmission.TenantAdmission.PolicyVersion()，避免同一语义出现第二个读取入口。
type StateReader interface {
	UserActive(ctx context.Context, tenantID, userID string) (bool, error)
	UsersActive(ctx context.Context, tenantID string, userIDs []string) (map[string]bool, error)
	RolesForUser(ctx context.Context, tenantID, userID string) ([]string, error)
}

// PolicyChecker 是 auth-service 进程内策略快照的 seam（由 policysnapshot.Snapshot 实现）。
// Authorize 用它做 RBAC + ABAC 判定，ValidateToken / Authorize 的角色列表也从它取——
// RolesFor 按 userID 返回全部绑定（含组织级），不经过 Casbin 组织作用域，
// 角色列表不证明平台身份。用户启用状态仍走 StateReader DB 直读。
type PolicyChecker interface {
	// Evaluate 返回同一视图下的决策、角色与实际加载版本。
	// 生产 adapter 必须实现它；不存在 RolesFor + Check + 旧 policy_version 的第二条路径。
	Evaluate(ctx context.Context, tenantID, subject, orgID, resource, action string, attrs map[string]any) (rbac.Decision, error)
	Check(ctx context.Context, tenantID, subject, orgID, resource, action string, attrs map[string]any) (bool, error)
	RolesFor(ctx context.Context, tenantID, subject string) ([]string, error)
	Invalidate(tenantID string)
}

// LockoutStore 是管理员侧读/清锁状态的完整接口，由 lockout.Service 实现。
// 读能力是构造期必需依赖，不再在请求里做可选能力发现。批量读是唯一入口：
// 逐个 Check 会让一次 RPC 产生 4N 次 Redis 往返。
type LockoutStore interface {
	CheckMany(ctx context.Context, keys []string) (map[string]lockout.Status, error)
	Clear(ctx context.Context, key string) error
}

// LockoutUserReader 批量提供用户的全部标识，用于读锁与解锁时展开 identifier key。
type LockoutUserReader interface {
	GetByIDs(ctx context.Context, ids []string) (map[string]*domain.User, error)
}

// Server 实现 authpb.AuthServiceServer。
type Server struct {
	authpb.UnimplementedAuthServiceServer
	verifier     TokenVerifier
	sessions     SessionStore
	states       StateReader
	revocation   platformcred.SubjectRevocation
	admission    tenantadmission.TenantAdmission
	identity     *identity.Resolver
	lockouts     LockoutStore
	lockoutUsers LockoutUserReader
	policies     PolicyChecker
	platform     PlatformChecker
	recovery     EmailVerificationSender
}

type PlatformChecker interface {
	Authorize(context.Context, string, string, string, string) (platformauth.Authority, error)
}

// ServerDeps is the production interface of the authoritative gRPC module.
type ServerDeps struct {
	Verifier     TokenVerifier
	Sessions     SessionStore
	States       StateReader
	Admission    tenantadmission.TenantAdmission
	Revocation   platformcred.SubjectRevocation
	Policies     PolicyChecker
	Platform     PlatformChecker
	Lockouts     LockoutStore
	LockoutUsers LockoutUserReader
	Recovery     EmailVerificationSender
}

// NewServer constructs the whole module in one call. A caller cannot
// omit the authoritative revocation module and leave global sign-out half-applied.
func NewServer(deps ServerDeps) *Server {
	if deps.Sessions == nil || deps.Revocation == nil || deps.Policies == nil || deps.Platform == nil ||
		deps.Lockouts == nil || deps.LockoutUsers == nil || deps.Recovery == nil {
		panic("grpcserver: incomplete authoritative module dependencies")
	}
	s := &Server{
		verifier: deps.Verifier, sessions: deps.Sessions, states: deps.States,
		admission:  tenantadmission.MustAdmission(deps.Admission),
		revocation: deps.Revocation,
		policies:   deps.Policies, platform: deps.Platform,
		lockouts: deps.Lockouts, lockoutUsers: deps.LockoutUsers, recovery: deps.Recovery,
	}
	s.identity = identity.New(identity.Deps{
		Verifier: deps.Verifier, States: deps.States, Admission: deps.Admission,
	})
	return s
}

var _ authpb.AuthServiceServer = (*Server)(nil)

// ClearLockout 清除管理员解锁对应的全部失败计数 key：userID key（归并锁） +
// 该用户手机号/邮箱/用户名三个 identifier key。只清 userID key 会让尚未归到
// userID 的历史失败计数继续把用户锁住。
func (s *Server) ClearLockout(ctx context.Context, req *authpb.ClearLockoutRequest) (*authpb.ClearLockoutResponse, error) {
	tenantID := strings.TrimSpace(req.GetTenantId())
	userID := strings.TrimSpace(req.GetUserId())
	if tenantID == "" || userID == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id and user_id are required")
	}
	bound, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return nil, status.Error(codes.PermissionDenied, "tenant context mismatch")
	}
	if _, err := s.admission.Admit(bound, tenantID); err != nil {
		reason := admissionCode(err)
		slog.Warn("grpc clear lockout: admission denied", "reason", reason, "tenant", tenantID)
		if reason == CodeTenantRegionMismatch {
			return nil, status.Error(codes.PermissionDenied, reason)
		}
		return nil, status.Error(codes.Unavailable, reason)
	}

	keys, err := s.userLockoutKeys(bound, tenantID, userID)
	if err != nil {
		return nil, err
	}
	for _, key := range keys {
		if err := s.lockouts.Clear(bound, key); err != nil {
			slog.Error("grpc clear lockout: failed", "error", err, "tenant", tenantID, "user", userID)
			return nil, status.Error(codes.Unavailable, "lockout clear failed")
		}
	}
	return &authpb.ClearLockoutResponse{Cleared: true}, nil
}

// ValidateToken 只把 identity.Resolve 的结果映射成 RPC 响应。
// 验签错误分类、租户绑定、准入、账号状态全部在 identity 模块内完成。
func (s *Server) ValidateToken(ctx context.Context, req *authpb.ValidateTokenRequest) (*authpb.ValidateTokenResponse, error) {
	invalid := func(code string) (*authpb.ValidateTokenResponse, error) {
		return &authpb.ValidateTokenResponse{Valid: false, ErrorCode: code}, nil
	}
	if req == nil || strings.TrimSpace(req.GetToken()) == "" {
		return invalid(CodeTokenMissing)
	}

	resolved, reason, cause := s.identity.Resolve(ctx, req.GetToken(), req.GetTenantId())
	// 严格语义：请求声明的目标租户与身份所属域不同即拒绝，
	// 即使解析期间还发生了别的原因码，也不让声明值越权。
	if resolved.TargetDiffers {
		return invalid(CodeTenantMismatch)
	}
	if reason != "" {
		if cause != nil {
			slog.Debug("grpc validate: resolution denied", "reason", reason, "error", cause)
		}
		return invalid(reason)
	}

	// 角色以策略快照为准（内存化），不合并 token 中的旧角色，避免撤销后仍可越权。
	// RolesFor 按 userID 取全部绑定（含组织级），不经 Casbin 组织作用域；
	// 快照未装配时退回 StateReader DB 直读（测试/本地装配），两者都 fail-closed。
	roles := resolved.Claims.Roles
	var err error
	if s.policies != nil {
		roles, err = s.policies.RolesFor(resolved.TenantCtx, resolved.TenantID, resolved.Claims.Subject)
	} else if s.states != nil {
		roles, err = s.states.RolesForUser(resolved.TenantCtx, resolved.TenantID, resolved.Claims.Subject)
	}
	if err != nil {
		slog.Error("grpc validate: roles lookup failed", "error", err,
			"tenant", resolved.TenantID, "user", resolved.Claims.Subject)
		return invalid(CodeStateUnavailable)
	}

	return &authpb.ValidateTokenResponse{
		Valid: true, UserId: resolved.Claims.Subject, TenantId: resolved.TenantID,
		Roles: roles, PolicyVersion: resolved.Admission.PolicyVersion(),
		ActorType: identity.ActorTypeFor(resolved.Claims),
		// 调用方身份只来自 token：应用自助接口用它比对 client_id。
		ClientId: resolved.Claims.ClientID,
	}, nil
}

// admissionCode 把准入拒绝映射为与 ValidateToken.error_code 共用的原因码：
// 地域不符 -> TENANT_REGION_MISMATCH（原 PermissionDenied 对应的 code），
// 其余（含状态不可用、未知错误）-> STATE_UNAVAILABLE（fail-closed）。
//
// 这里不再映射成 gRPC status error：admin 的 resilient client 会把 codes.Unavailable
// 当成可重试的传输故障，业务级租户停用因此被放大成重试/熔断。准入拒绝是业务判定，
// 应像 ValidateToken 一样以响应体表达失败。
func admissionCode(err error) string {
	return tenantadmission.GRPCCodeFor(err)
}

// GetSession 查询 SSO Session 是否仍然有效。
// error_code 区分「准入被拒」（非空）与「查询正常但会话无效」（空串）——
// 此前两者都只返回 Active=false，调用方无法判断是否该重试或告警。
func (s *Server) GetSession(ctx context.Context, req *authpb.GetSessionRequest) (*authpb.GetSessionResponse, error) {
	if req == nil || strings.TrimSpace(req.GetTenantId()) == "" {
		return &authpb.GetSessionResponse{Active: false, ErrorCode: CodeTenantMissing}, nil
	}
	if req.GetSessionId() == "" {
		return &authpb.GetSessionResponse{Active: false, ErrorCode: CodeSessionNotFound}, nil
	}
	// 租户准入前置：跨区/停用租户不得读到 Active=true；
	// 拒绝时不触碰 session 与权威状态查询，返回 fail-closed 响应体而非 gRPC status error。
	if _, err := s.admission.Admit(ctx, req.GetTenantId()); err != nil {
		code := admissionCode(err)
		slog.Warn("grpc get session: admission denied", "reason", code, "tenant", req.GetTenantId())
		return &authpb.GetSessionResponse{Active: false, ErrorCode: code}, nil
	}
	// session_id 是 token 的 sid，也就是会话的公开句柄——不是 iam_sso Cookie 的口令。
	// 资源端只持有 token，因此这里只能按句柄查；句柄泄漏也无法换取会话。
	sess, err := s.sessions.GetByHandle(ctx, req.GetTenantId(), req.GetSessionId())
	if err != nil {
		// 「会话不存在 / 已过期 / 凭据代际失效」是查询正常完成的结果，
		// 不是基础设施故障：必须先按 ErrNoSession 分流，否则每个失效会话都会被
		// 报成 STATE_UNAVAILABLE，调用方会把普通登出当成 Redis/DB 故障。
		if errors.Is(err, sso.ErrNoSession) {
			return &authpb.GetSessionResponse{Active: false}, nil
		}
		// 查询故障不是「会话不存在」：必须带 STATE_UNAVAILABLE，调用方才不会误刷新/重登。
		return &authpb.GetSessionResponse{Active: false, ErrorCode: CodeStateUnavailable}, nil
	}
	if sess == nil {
		// 存储实现返回 (nil, nil) 时同样按「无此会话」处理，与 ErrNoSession 等价。
		return &authpb.GetSessionResponse{Active: false}, nil
	}
	if s.states != nil {
		active, err := s.states.UserActive(ctx, req.GetTenantId(), sess.UserID)
		if err != nil {
			return &authpb.GetSessionResponse{Active: false, ErrorCode: CodeStateUnavailable}, nil
		}
		if !active {
			return &authpb.GetSessionResponse{Active: false}, nil // 用户已停用，正常查询结果
		}
	}
	return &authpb.GetSessionResponse{Active: true, UserId: sess.UserID}, nil
}

// CheckUsers 批量查询用户在租户下是否可用；未查询到的用户一律返回 false。
// error_code 语义同 GetSession：非空为拒绝/不可用，空串为查询正常完成。
func (s *Server) CheckUsers(ctx context.Context, req *authpb.CheckUsersRequest) (*authpb.CheckUsersResponse, error) {
	result := map[string]bool{}
	if req == nil {
		return &authpb.CheckUsersResponse{Active: result, ErrorCode: CodeTenantMissing}, nil
	}
	for _, id := range req.GetUserIds() {
		result[id] = false
	}
	if strings.TrimSpace(req.GetTenantId()) == "" {
		return &authpb.CheckUsersResponse{Active: result, ErrorCode: CodeTenantMissing}, nil
	}
	if len(result) == 0 {
		return &authpb.CheckUsersResponse{Active: result}, nil
	}
	// 租户准入前置：跨区/停用租户拿不到任何 Active=true，
	// 拒绝时不触碰权威状态查询，返回 fail-closed 响应体而非 gRPC status error。
	if _, err := s.admission.Admit(ctx, req.GetTenantId()); err != nil {
		code := admissionCode(err)
		slog.Warn("grpc check users: admission denied", "reason", code, "tenant", req.GetTenantId())
		return &authpb.CheckUsersResponse{Active: result, ErrorCode: code}, nil
	}
	ids := make([]string, 0, len(result))
	for id := range result {
		ids = append(ids, id)
	}
	active, err := s.states.UsersActive(ctx, req.GetTenantId(), ids)
	if err != nil {
		return &authpb.CheckUsersResponse{Active: result, ErrorCode: CodeStateUnavailable}, nil // fail closed
	}
	for id, ok := range active {
		if _, requested := result[id]; requested {
			result[id] = ok
		}
	}
	return &authpb.CheckUsersResponse{Active: result}, nil
}

// RevokeUserTokens 委托权威撤销模块执行账号级全局下线（代际递增 → 撤销标记 → 会话清理）。
// 账号不存在返回 codes.NotFound（ADR-0005），权威状态故障返回 codes.Unavailable。
func (s *Server) RevokeUserTokens(ctx context.Context, req *authpb.RevokeUserTokensRequest) (*authpb.RevokeUserTokensResponse, error) {
	if req == nil || req.GetTenantId() == "" || req.GetUserId() == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id and user_id are required")
	}
	err := s.revocation.Revoke(ctx, platformcred.Scope{
		TenantID: req.GetTenantId(),
		UserID:   req.GetUserId(),
		Target:   platformcred.TargetAccount,
		Reason:   platformcred.ReasonLogoutAll,
	})
	if err != nil {
		if errors.Is(err, credentialstate.ErrAccountNotFound) {
			return nil, status.Error(codes.NotFound, "account not found")
		}
		slog.Error("grpc revoke user tokens failed", "error", err, "tenant", req.GetTenantId(), "user", req.GetUserId())
		return nil, status.Error(codes.Unavailable, "revoke user tokens failed")
	}
	return &authpb.RevokeUserTokensResponse{Revoked: true}, nil
}

// Authorize 是集中式认证鉴权入口：身份只从 token 解析，调用方无法伪造 userID。
// 身份事实由 identity.Resolve 一次产出；本函数只做平台授权分支与策略判定的响应映射。
// 鉴权拒绝（策略不放行）返回 allowed=false 且 error_code 为空；认证/系统失败
// 返回 error_code 供调用方区分。
func (s *Server) Authorize(ctx context.Context, req *authpb.AuthorizeRequest) (*authpb.AuthorizeResponse, error) {
	return s.authorizeWithResolver(ctx, req, s.identity)
}

// AuthorizeForAudience 在显式受控的 OAuth audience 上执行同一份权威判定，
// 供 HTTP /oauth2/authorize-check 在验证调用方 resource_audiences 后使用。
// audience 必须由服务端从已认证调用方的登记范围选出，绝不能来自未认证输入。
func (s *Server) AuthorizeForAudience(ctx context.Context, req *authpb.AuthorizeRequest, audience string) (*authpb.AuthorizeResponse, error) {
	audience = strings.TrimSpace(audience)
	if audience == "" {
		return s.authorizeWithResolver(ctx, req, s.identity)
	}
	if av, ok := s.verifier.(interface {
		VerifyAccessToken(ctx context.Context, token, audience string) (oidc.TokenClaims, error)
	}); ok {
		resolver := identity.New(identity.Deps{
			Verifier:  pinnedAudienceVerifier{verifier: av, audience: audience},
			States:    s.states,
			Admission: s.admission,
		})
		return s.authorizeWithResolver(ctx, req, resolver)
	}
	return s.authorizeWithResolver(ctx, req, s.identity)
}

type pinnedAudienceVerifier struct {
	verifier interface {
		VerifyAccessToken(ctx context.Context, token, audience string) (oidc.TokenClaims, error)
	}
	audience string
}

func (v pinnedAudienceVerifier) VerifyToken(ctx context.Context, token string) (oidc.TokenClaims, error) {
	return v.verifier.VerifyAccessToken(ctx, token, v.audience)
}

func (s *Server) authorizeWithResolver(ctx context.Context, req *authpb.AuthorizeRequest, resolver *identity.Resolver) (*authpb.AuthorizeResponse, error) {
	deny := func(code string) (*authpb.AuthorizeResponse, error) {
		return &authpb.AuthorizeResponse{Allowed: false, ErrorCode: code}, nil
	}
	if req == nil || strings.TrimSpace(req.GetToken()) == "" {
		return deny(CodeTokenMissing)
	}
	if strings.TrimSpace(req.GetResource()) == "" || strings.TrimSpace(req.GetAction()) == "" {
		return deny(CodeValidation)
	}

	resolved, reason, cause := resolver.Resolve(ctx, req.GetToken(), req.GetTenantId())
	// 目标租户与身份所属域不同且已完成租户绑定时，identity 返回 ReasonTenantMismatch，
	// 但事实是完整的。只有平台授权路径可以带着这个事实继续；绑定失败的 mismatch
	// 与其余路径一律按拒绝处理，不能带着未绑定的 context 调平台 checker。
	crossTenant := reason == CodeTenantMismatch && resolved.TargetDiffers && resolved.Bound
	if reason != "" && !crossTenant {
		if cause != nil {
			slog.Debug("grpc authorize: resolution denied", "reason", reason, "error", cause)
		}
		return deny(reason)
	}
	tenantID := resolved.Claims.TenantID
	if tenantID == "" {
		return deny(CodeTenantMissing)
	}
	targetTenant := resolved.TargetTenant
	ctx = resolved.TenantCtx

	// Platform grants never come from ordinary role names or JWT claims.
	// 平台身份域的操作者可以管理另一目标租户：目标租户是授权作用对象，
	// 不是身份所属域；这条路径不得被上面的 mismatch 拒绝吞掉。
	if s.platform != nil {
		capability := "tenant.manage"
		if targetTenant == tenantID && !strings.HasPrefix(req.GetResource(), "/api/v1/tenants") {
			capability = "platform.manage"
		}
		grantTarget := targetTenant
		if req.GetResource() == "/api/v1/tenants" {
			grantTarget = ""
		}
		authority, perr := s.platform.Authorize(ctx, tenantID, resolved.Claims.Subject, grantTarget, capability)
		if perr != nil {
			return deny(CodeStateUnavailable)
		}
		if authority.Platform {
			return &authpb.AuthorizeResponse{
				Allowed: authority.Allowed, UserId: resolved.Claims.Subject,
				TenantId: targetTenant, IdentityTenantId: tenantID,
				PlatformAuthority: authority.Allowed, PlatformSuperadmin: authority.Superadmin,
				PolicyVersion: resolved.Admission.PolicyVersion(),
				ActorType:     identity.ActorTypeFor(resolved.Claims),
			}, nil
		}
	}
	if targetTenant != tenantID {
		return deny(CodeTenantMismatch)
	}
	// 平台级租户管理端点不接受业务角色；契约声明为 tenant scope 的自助路由
	// （当前 /tenants/me/config）仍走正常策略判定，否则业务管理员永远无法配置。
	if strings.HasPrefix(req.GetResource(), "/api/v1/tenants") &&
		!admincontract.TenantScopedPath(req.GetResource()) {
		return &authpb.AuthorizeResponse{
			UserId: resolved.Claims.Subject, TenantId: tenantID, IdentityTenantId: tenantID,
			ActorType: identity.ActorTypeFor(resolved.Claims),
		}, nil
	}

	// 策略快照是判定与版本的唯一来源；构造期保证装配，
	// 绝不降级用 RolesFor + Check + 准入时的旧 policy_version 贴标签。
	attrs := make(map[string]any, len(req.GetAttrs()))
	for key, value := range req.GetAttrs() {
		attrs[key] = value
	}
	// 策略对象是语义权限码，transport path 只用于平台授权分支。
	// 语义坐标走显式字段；attrs 只承载 ABAC 属性，其中的同名旧 key 一律忽略，
	// 否则调用方可以用属性覆盖授权主键。
	resource := req.GetResource()
	action := strings.ToLower(req.GetAction())
	if code := strings.TrimSpace(req.GetPermissionResource()); code != "" {
		resource = code
	}
	if semantic := strings.TrimSpace(req.GetPermissionAction()); semantic != "" {
		action = semantic
	}
	// OAuth 授权面：应用签发的 token 带业务 scope，请求的语义坐标必须被
	// scope 覆盖。IAM 管理面 token 只带 OIDC 内建 scope，授权面由管理面
	// RBAC 表达（见 scopecheck.HasBusinessScope 的注释），不在此重复判定。
	if scopecheck.HasBusinessScope(resolved.Claims.Scope) &&
		!scopecheck.Covers(resolved.Claims.Scope, resource, action) {
		return &authpb.AuthorizeResponse{
			Allowed: false, UserId: resolved.Claims.Subject, TenantId: tenantID,
			IdentityTenantId: tenantID, ErrorCode: CodeScopeInsufficient,
			ActorType: identity.ActorTypeFor(resolved.Claims),
		}, nil
	}
	decision, err := s.policies.Evaluate(ctx, tenantID, resolved.Claims.Subject,
		req.GetOrgId(), resource, action, attrs)
	if err != nil {
		slog.Error("grpc authorize: policy evaluation failed", "error", err,
			"tenant", tenantID, "user", resolved.Claims.Subject)
		return deny(CodeStateUnavailable)
	}
	return &authpb.AuthorizeResponse{
		Allowed: decision.Allowed, UserId: resolved.Claims.Subject,
		TenantId: tenantID, IdentityTenantId: tenantID,
		PolicyVersion: decision.Version, Roles: decision.Roles,
		ActorType: identity.ActorTypeFor(resolved.Claims),
	}, nil
}

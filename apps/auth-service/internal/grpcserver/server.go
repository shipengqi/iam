// Package grpcserver 暴露 auth-service 的权威校验能力供内部服务同步调用。
// 管理面不得直接读取 auth-service 的表，必须经由本服务。
package grpcserver

import (
	"context"
	"errors"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	"github.com/iam-platform/iam/packages/go/platform/platformauth"
	"log/slog"
	"strings"

	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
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
	CodeTokenMissing   = "TOKEN_MISSING"
	CodeTokenInvalid   = "TOKEN_INVALID"
	CodeTokenExpired   = "TOKEN_EXPIRED"
	CodeTokenRevoked   = "TOKEN_REVOKED"
	CodeTenantMissing  = "TENANT_MISSING"
	CodeTenantMismatch = "TENANT_MISMATCH"
	// 租户准入原因码与 tenantadmission 同源，调用方据此区分重试与拒绝。
	CodeTenantRegionMismatch = tenantadmission.CodeTenantRegionMismatch
	CodeTenantDisabled       = tenantadmission.CodeTenantDisabled
	CodeTenantDeleted        = tenantadmission.CodeTenantDeleted
	CodeTenantNotFound       = tenantadmission.CodeTenantNotFound
	CodeUserDisabled         = "USER_DISABLED"
	CodeStateUnavailable     = tenantadmission.CodeStateUnavailable
	CodeSessionNotFound      = "SESSION_NOT_FOUND"
	CodeValidation           = "VALIDATION_ERROR"
)

// CodeSuperAdminRole is a legacy business label, never platform authority.
const CodeSuperAdminRole = "superadmin"

// TokenVerifier 校验 JWT 签名与有效期，由 oidc.KeyManager 实现。
type TokenVerifier interface {
	VerifyToken(ctx context.Context, token string) (oidc.TokenClaims, error)
}

// SessionStore 只需 Get 能力，由 sso.RedisStore 实现。
type SessionStore interface {
	Get(ctx context.Context, tenantID, sessionID string) (*sso.Session, error)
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
	Check(ctx context.Context, tenantID, subject, orgID, resource, action string, attrs map[string]any) (bool, error)
	RolesFor(ctx context.Context, tenantID, subject string) ([]string, error)
	Invalidate(tenantID string)
}

// LockoutClearer 清除单个失败计数 key（由 lockout.Service 实现）。
type LockoutClearer interface {
	Clear(ctx context.Context, key string) error
}

// LockoutUserReader 提供用户的全部标识，用于解锁时清掉 identifier key。
type LockoutUserReader interface {
	GetByID(ctx context.Context, id string) (*domain.User, error)
}

// Server 实现 authpb.AuthServiceServer。
type Server struct {
	authpb.UnimplementedAuthServiceServer
	verifier     TokenVerifier
	sessions     SessionStore
	states       StateReader
	revocations  oidc.RevocationStore
	admission    tenantadmission.TenantAdmission
	lockouts     LockoutClearer
	lockoutUsers LockoutUserReader
	policies     PolicyChecker
	platform     PlatformChecker
	credentials  credentialstate.Bumper
}

type PlatformChecker interface {
	Authorize(context.Context, string, string, string, string) (platformauth.Authority, error)
}

func (s *Server) SetPlatformChecker(checker PlatformChecker) { s.platform = checker }

// SetCredentialBumper 注入权威代际递增器；生产装配必须调用，
// 否则跨服务全局下线只写 Redis 标记，不能持久作废旧认证。
func (s *Server) SetCredentialBumper(b credentialstate.Bumper) { s.credentials = b }

// SetPolicyChecker 注入进程内策略快照；nil 时 Authorize 返回 STATE_UNAVAILABLE
// （fail-closed）。ValidateToken 的角色/状态始终走 StateReader DB 直读。生产必须注入。
func (s *Server) SetPolicyChecker(p PolicyChecker) { s.policies = p }

// SetLockout 注入解锁依赖；nil 属装配遗漏，ClearLockout 会返回 Unavailable，
// 不会静默返回成功（admin 解锁不能假成功）。
func (s *Server) SetLockout(clearer LockoutClearer, users LockoutUserReader) {
	s.lockouts, s.lockoutUsers = clearer, users
}

// ServerDeps is the production interface of the authoritative gRPC module.
type ServerDeps struct {
	Verifier     TokenVerifier
	Sessions     SessionStore
	States       StateReader
	Admission    tenantadmission.TenantAdmission
	Revocations  oidc.RevocationStore
	Credentials  credentialstate.Bumper
	Policies     PolicyChecker
	Platform     PlatformChecker
	Lockouts     LockoutClearer
	LockoutUsers LockoutUserReader
}

// NewServerWithDeps constructs the whole module in one call. A caller cannot
// forget the credential bumper and leave global sign-out half-applied.
func NewServerWithDeps(deps ServerDeps) *Server {
	if deps.Credentials == nil || deps.Policies == nil || deps.Platform == nil ||
		deps.Lockouts == nil || deps.LockoutUsers == nil {
		panic("grpcserver: incomplete authoritative module dependencies")
	}
	return &Server{
		verifier: deps.Verifier, sessions: deps.Sessions, states: deps.States,
		admission:   tenantadmission.MustAdmission(deps.Admission),
		revocations: deps.Revocations, credentials: deps.Credentials,
		policies: deps.Policies, platform: deps.Platform,
		lockouts: deps.Lockouts, lockoutUsers: deps.LockoutUsers,
	}
}

// NewServer is the legacy constructor kept for tests that wire a subset.
func NewServer(verifier TokenVerifier, sessions SessionStore, states StateReader,
	admission tenantadmission.TenantAdmission, revocations ...oidc.RevocationStore) *Server {
	s := &Server{
		verifier: verifier, sessions: sessions, states: states,
		admission: tenantadmission.MustAdmission(admission),
	}
	if len(revocations) > 0 {
		s.revocations = revocations[0]
	}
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
	if s.lockouts == nil || s.lockoutUsers == nil {
		return nil, status.Error(codes.Unavailable, "lockout dependencies not configured")
	}
	if _, err := s.admission.Admit(ctx, tenantID); err != nil {
		reason := admissionCode(err)
		slog.Warn("grpc clear lockout: admission denied", "reason", reason, "tenant", tenantID)
		if reason == CodeTenantRegionMismatch {
			return nil, status.Error(codes.PermissionDenied, reason)
		}
		return nil, status.Error(codes.Unavailable, reason)
	}

	keys := []string{lockout.UserKey(tenantID, userID)}
	if user, err := s.lockoutUsers.GetByID(ctx, userID); err == nil && user != nil {
		for _, identifier := range []string{user.Phone, user.Email, user.Username} {
			if identifier != "" {
				keys = append(keys, lockout.IdentifierKey(tenantID, identifier))
			}
		}
	} else if err != nil {
		slog.Warn("grpc clear lockout: user lookup failed, clearing user key only",
			"error", err, "tenant", tenantID, "user", userID)
	}
	for _, key := range keys {
		if err := s.lockouts.Clear(ctx, key); err != nil {
			slog.Error("grpc clear lockout: failed", "error", err, "tenant", tenantID, "user", userID)
			return nil, status.Error(codes.Unavailable, "lockout clear failed")
		}
	}
	return &authpb.ClearLockoutResponse{Cleared: true}, nil
}

// ValidateToken 先本地验签（快速路径），再查询权威状态：
// 用户停用、角色变更、策略版本均以 auth-service 的读模型为准。
func (s *Server) ValidateToken(ctx context.Context, req *authpb.ValidateTokenRequest) (*authpb.ValidateTokenResponse, error) {
	invalid := func(code string) (*authpb.ValidateTokenResponse, error) {
		return &authpb.ValidateTokenResponse{Valid: false, ErrorCode: code}, nil
	}
	if s.verifier == nil || req == nil || strings.TrimSpace(req.GetToken()) == "" {
		return invalid(CodeTokenMissing)
	}

	claims, err := s.verifier.VerifyToken(ctx, req.GetToken())
	if err != nil {
		code := CodeTokenInvalid
		switch {
		case errors.Is(err, oidc.ErrTokenRevoked):
			code = CodeTokenRevoked
		case errors.Is(err, oidc.ErrRevocationUnavailable):
			code = CodeStateUnavailable
		case strings.Contains(strings.ToLower(err.Error()), "expired"):
			code = CodeTokenExpired
		}
		return invalid(code)
	}

	tenantID := claims.TenantID
	if requested := strings.TrimSpace(req.GetTenantId()); requested != "" {
		if tenantID != "" && tenantID != requested {
			return invalid(CodeTenantMismatch)
		}
		tenantID = requested
	}
	if tenantID == "" || claims.Subject == "" {
		return invalid(CodeTenantMissing)
	}

	// 唯一可信边界：验签和租户一致性已通过，才把租户绑定进 context。
	// 已有其他租户的 context 直接拒绝，声明值不能覆盖。
	tenantCtx, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return invalid(CodeTenantMismatch)
	}

	// 租户准入前置检查：跨区/状态不可用立即拒绝，不查 UserActive/Roles。
	// 入口不写任何地域/状态判断，错误到错误码的映射统一由 admissionCode 完成。
	adm, err := s.admission.Admit(tenantCtx, tenantID)
	if err != nil {
		return invalid(admissionCode(err))
	}
	// policy_version 唯一来源是已准入上下文：查不到就 503，不存在「沿用 token 旧 pv」的回退。
	policyVersion := adm.PolicyVersion()

	roles := claims.Roles
	if s.states != nil {
		// 用户状态仍走权威 DB 直读：停用立即生效是已验证的安全保证，不随内存化退化。
		active, err := s.states.UserActive(tenantCtx, tenantID, claims.Subject)
		if err != nil {
			slog.Error("grpc validate: user status lookup failed", "error", err, "tenant", tenantID, "user", claims.Subject)
			return invalid(CodeStateUnavailable)
		}
		if !active {
			return invalid(CodeUserDisabled)
		}
	}

	// 角色以策略快照为准（内存化），不合并 token 中的旧角色，避免撤销后仍可越权。
	// RolesFor 按 userID 取全部绑定（含组织级），不经 Casbin 组织作用域；
	// 快照未装配时退回 StateReader DB 直读（测试/本地装配），两者都 fail-closed。
	if s.policies != nil {
		roles, err = s.policies.RolesFor(tenantCtx, tenantID, claims.Subject)
	} else if s.states != nil {
		roles, err = s.states.RolesForUser(tenantCtx, tenantID, claims.Subject)
	}
	if err != nil {
		slog.Error("grpc validate: roles lookup failed", "error", err, "tenant", tenantID, "user", claims.Subject)
		return invalid(CodeStateUnavailable)
	}

	return &authpb.ValidateTokenResponse{
		Valid: true, UserId: claims.Subject, TenantId: tenantID,
		Roles: roles, PolicyVersion: policyVersion,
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
	if s.sessions == nil {
		return &authpb.GetSessionResponse{Active: false, ErrorCode: CodeStateUnavailable}, nil
	}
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
	sess, err := s.sessions.Get(ctx, req.GetTenantId(), req.GetSessionId())
	if err != nil {
		// 查询故障不是「会话不存在」：必须带 STATE_UNAVAILABLE，调用方才不会误刷新/重登。
		return &authpb.GetSessionResponse{Active: false, ErrorCode: CodeStateUnavailable}, nil
	}
	if sess == nil {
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
	if s.states == nil {
		return &authpb.CheckUsersResponse{Active: result, ErrorCode: CodeStateUnavailable}, nil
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

// RevokeUserTokens 立即撤销用户在租户下的全部 access token。
// 撤销失败（含未配置存储）返回 codes.Unavailable，不再返回 Revoked:false,nil 伪成功。
func (s *Server) RevokeUserTokens(ctx context.Context, req *authpb.RevokeUserTokensRequest) (*authpb.RevokeUserTokensResponse, error) {
	if req == nil || req.GetTenantId() == "" || req.GetUserId() == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant_id and user_id are required")
	}
	if s.revocations == nil {
		return nil, status.Error(codes.Unavailable, "revocation store not configured")
	}
	// 全局下线必须先递增身份所属域的权威代际，再写加速标记。
	if s.credentials == nil {
		return nil, status.Error(codes.Unavailable, "credential state not configured")
	}
	if err := s.credentials.Bump(ctx, req.GetTenantId(), req.GetUserId()); err != nil {
		slog.Error("grpc credential bump failed", "error", err, "tenant", req.GetTenantId(), "user", req.GetUserId())
		return nil, status.Error(codes.Unavailable, "bump credential version failed")
	}
	if err := s.revocations.RevokeUser(ctx, req.GetTenantId(), req.GetUserId(), oidc.DefaultRevocationTTL); err != nil {
		slog.Error("grpc revoke tokens failed", "error", err, "tenant", req.GetTenantId(), "user", req.GetUserId())
		return nil, status.Error(codes.Unavailable, "revoke user tokens failed")
	}
	return &authpb.RevokeUserTokensResponse{Revoked: true}, nil
}

// Authorize 是集中式认证鉴权入口：身份只从 token 解析，调用方无法伪造 userID。
// 顺序为 验签 → 租户一致性 → 准入 → 用户状态 → 策略判定；任一失败 fail-closed。
// 鉴权拒绝（策略不放行）返回 allowed=false 且 error_code 为空；认证/系统失败
// 返回 error_code 供调用方区分。
func (s *Server) Authorize(ctx context.Context, req *authpb.AuthorizeRequest) (*authpb.AuthorizeResponse, error) {
	deny := func(code string) (*authpb.AuthorizeResponse, error) {
		return &authpb.AuthorizeResponse{Allowed: false, ErrorCode: code}, nil
	}
	if s.verifier == nil || req == nil || strings.TrimSpace(req.GetToken()) == "" {
		return deny(CodeTokenMissing)
	}
	if strings.TrimSpace(req.GetResource()) == "" || strings.TrimSpace(req.GetAction()) == "" {
		return deny(CodeValidation)
	}

	claims, err := s.verifier.VerifyToken(ctx, req.GetToken())
	if err != nil {
		code := CodeTokenInvalid
		switch {
		case errors.Is(err, oidc.ErrTokenRevoked):
			code = CodeTokenRevoked
		case errors.Is(err, oidc.ErrRevocationUnavailable):
			code = CodeStateUnavailable
		case strings.Contains(strings.ToLower(err.Error()), "expired"):
			code = CodeTokenExpired
		}
		return deny(code)
	}

	tenantID := claims.TenantID
	targetTenant := strings.TrimSpace(req.GetTenantId())
	if targetTenant == "" {
		targetTenant = tenantID
	}
	if tenantID == "" || claims.Subject == "" {
		return deny(CodeTenantMissing)
	}

	// 唯一可信边界：验签和租户一致性已通过，才把租户绑定进 context。
	// 已有其他租户的 context 直接拒绝，声明值不能覆盖。
	tenantCtx, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return deny(CodeTenantMismatch)
	}

	// 准入前置：跨区/状态不可用直接拒绝，不查用户状态与策略。
	adm, err := s.admission.Admit(tenantCtx, tenantID)
	if err != nil {
		return deny(admissionCode(err))
	}
	// 用户启用状态走 DB 直读，保留停用即时生效。
	if s.states != nil {
		active, err := s.states.UserActive(tenantCtx, tenantID, claims.Subject)
		if err != nil {
			slog.Error("grpc authorize: user status lookup failed", "error", err, "tenant", tenantID, "user", claims.Subject)
			return deny(CodeStateUnavailable)
		}
		if !active {
			return deny(CodeUserDisabled)
		}
	}

	// Platform grants never come from ordinary role names or JWT claims.
	if s.platform != nil {
		capability := "tenant.manage"
		if targetTenant == tenantID && !strings.HasPrefix(req.GetResource(), "/api/v1/tenants") {
			capability = "platform.manage"
		}
		grantTarget := targetTenant
		if req.GetResource() == "/api/v1/tenants" {
			grantTarget = ""
		}
		authority, perr := s.platform.Authorize(tenantCtx, tenantID, claims.Subject, grantTarget, capability)
		if perr != nil {
			return deny(CodeStateUnavailable)
		}
		if authority.Platform {
			return &authpb.AuthorizeResponse{Allowed: authority.Allowed, UserId: claims.Subject, TenantId: targetTenant, IdentityTenantId: tenantID, PlatformAuthority: authority.Allowed, PlatformSuperadmin: authority.Superadmin, PolicyVersion: adm.PolicyVersion()}, nil
		}
	}
	if targetTenant != tenantID {
		return deny(CodeTenantMismatch)
	}
	if strings.HasPrefix(req.GetResource(), "/api/v1/tenants") {
		return &authpb.AuthorizeResponse{UserId: claims.Subject, TenantId: tenantID, IdentityTenantId: tenantID}, nil
	}
	// A production snapshot supplies roles, decision and its actual version from
	// one view. Tenant admission's earlier version cannot label newer policy data.
	if evaluator, ok := s.policies.(interface {
		Evaluate(context.Context, string, string, string, string, string, map[string]any) (rbac.Decision, error)
	}); ok {
		attrs := make(map[string]any, len(req.GetAttrs()))
		for key, value := range req.GetAttrs() {
			attrs[key] = value
		}
		decision, err := evaluator.Evaluate(tenantCtx, tenantID, claims.Subject, req.GetOrgId(), req.GetResource(), strings.ToLower(req.GetAction()), attrs)
		if err != nil {
			return deny(CodeStateUnavailable)
		}
		return &authpb.AuthorizeResponse{Allowed: decision.Allowed, UserId: claims.Subject, TenantId: tenantID, IdentityTenantId: tenantID, PolicyVersion: decision.Version, Roles: decision.Roles}, nil
	}
	var roles []string
	if s.policies != nil {
		roles, err = s.policies.RolesFor(tenantCtx, tenantID, claims.Subject)
	} else if s.states != nil {
		roles, err = s.states.RolesForUser(tenantCtx, tenantID, claims.Subject)
	}
	if err != nil {
		return deny(CodeStateUnavailable)
	}

	// 策略快照未装配时 fail-closed：绝不降级用 token 里的旧角色放行。
	if s.policies == nil {
		slog.Error("grpc authorize: policy checker not configured", "tenant", tenantID)
		return deny(CodeStateUnavailable)
	}
	attrs := make(map[string]any, len(req.GetAttrs()))
	for key, value := range req.GetAttrs() {
		attrs[key] = value
	}
	allowed, err := s.policies.Check(tenantCtx, tenantID, claims.Subject, req.GetOrgId(),
		req.GetResource(), strings.ToLower(req.GetAction()), attrs)
	if err != nil {
		slog.Error("grpc authorize: policy check failed", "error", err, "tenant", tenantID, "user", claims.Subject)
		return deny(CodeStateUnavailable)
	}

	return &authpb.AuthorizeResponse{
		Allowed: allowed, UserId: claims.Subject, TenantId: tenantID, IdentityTenantId: tenantID,
		PolicyVersion: adm.PolicyVersion(), Roles: roles,
	}, nil
}

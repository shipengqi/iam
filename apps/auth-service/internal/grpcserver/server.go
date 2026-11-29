// Package grpcserver 暴露 auth-service 的权威校验能力供内部服务同步调用。
// 管理面不得直接读取 auth-service 的表，必须经由本服务。
package grpcserver

import (
	"context"
	"errors"
	"log/slog"
	"strings"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	authpb 	"github.com/iam-platform/iam/packages/go/proto"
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
	// CodeTenantRegionMismatch 是租户地域与集群地域不符时的校验失败原因码。
	CodeTenantRegionMismatch = "TENANT_REGION_MISMATCH"
	CodeUserDisabled         = "USER_DISABLED"
	CodeStateUnavailable     = "STATE_UNAVAILABLE"
	CodeSessionNotFound      = "SESSION_NOT_FOUND"
)

// TokenVerifier 校验 JWT 签名与有效期，由 oidc.KeyManager 实现。
type TokenVerifier interface {
	VerifyToken(ctx context.Context, token string) (oidc.TokenClaims, error)
}

// SessionStore 只需 Get 能力，由 sso.RedisStore 实现。
type SessionStore interface {
	Get(ctx context.Context, tenantID, sessionID string) (*sso.Session, error)
}

// StateReader 提供权威状态：用户是否启用、实时角色、租户策略版本。
// 实现必须遵守租户隔离约束（经 db.Store.Scoped 访问）。
type StateReader interface {
	UserActive(ctx context.Context, tenantID, userID string) (bool, error)
	UsersActive(ctx context.Context, tenantID string, userIDs []string) (map[string]bool, error)
	RolesForUser(ctx context.Context, tenantID, userID string) ([]string, error)
	PolicyVersion(ctx context.Context, tenantID string) (int64, error)
}

// Server 实现 authpb.AuthServiceServer。
type Server struct {
	authpb.UnimplementedAuthServiceServer
	verifier    TokenVerifier
	sessions    SessionStore
	states      StateReader
	revocations oidc.RevocationStore
	admission   tenantadmission.TenantAdmission
}

func NewServer(verifier TokenVerifier, sessions SessionStore, states StateReader, revocations ...oidc.RevocationStore) *Server {
	s := &Server{verifier: verifier, sessions: sessions, states: states}
	if len(revocations) > 0 {
		s.revocations = revocations[0]
	}
	return s
}

// SetAdmission 注入租户准入 seam。未注入时 ValidateToken 行为与旧版完全一致（向后兼容）。
func (s *Server) SetAdmission(a tenantadmission.TenantAdmission) { s.admission = a }

var _ authpb.AuthServiceServer = (*Server)(nil)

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

	// 租户准入前置检查：跨区/状态不可用立即拒绝，不查 UserActive/Roles/PolicyVersion。
	// 入口不写任何地域/状态判断，错误到错误码的映射统一由 GRPCCodeFor 完成。
	if s.admission != nil {
		if _, err := s.admission.Admit(ctx, tenantID); err != nil {
			return invalid(tenantadmission.GRPCCodeFor(err, CodeTenantRegionMismatch, CodeStateUnavailable))
		}
	}

	roles := claims.Roles
	policyVersion := claims.PolicyVersion
	if s.states != nil {
		active, err := s.states.UserActive(ctx, tenantID, claims.Subject)
		if err != nil {
			slog.Error("grpc validate: user status lookup failed", "error", err, "tenant", tenantID, "user", claims.Subject)
			return invalid(CodeStateUnavailable)
		}
		if !active {
			return invalid(CodeUserDisabled)
		}
		// 角色以数据库为准，不合并 token 中的旧角色，避免撤销角色后仍可越权。
		roles, err = s.states.RolesForUser(ctx, tenantID, claims.Subject)
		if err != nil {
			slog.Error("grpc validate: roles lookup failed", "error", err, "tenant", tenantID, "user", claims.Subject)
			return invalid(CodeStateUnavailable)
		}
		if version, err := s.states.PolicyVersion(ctx, tenantID); err == nil {
			policyVersion = version
		} else {
			slog.Warn("grpc validate: policy version lookup failed, using token claim", "error", err, "tenant", tenantID)
		}
	}

	return &authpb.ValidateTokenResponse{
		Valid: true, UserId: claims.Subject, TenantId: tenantID,
		Roles: roles, PolicyVersion: policyVersion,
	}, nil
}

// GetSession 查询 SSO Session 是否仍然有效。
func (s *Server) GetSession(ctx context.Context, req *authpb.GetSessionRequest) (*authpb.GetSessionResponse, error) {
	if s.sessions == nil || req == nil || req.GetSessionId() == "" {
		return &authpb.GetSessionResponse{Active: false}, nil
	}
	sess, err := s.sessions.Get(ctx, req.GetTenantId(), req.GetSessionId())
	if err != nil || sess == nil {
		return &authpb.GetSessionResponse{Active: false}, nil
	}
	if s.states != nil {
		active, err := s.states.UserActive(ctx, req.GetTenantId(), sess.UserID)
		if err != nil || !active {
			return &authpb.GetSessionResponse{Active: false}, nil
		}
	}
	return &authpb.GetSessionResponse{Active: true, UserId: sess.UserID}, nil
}

// CheckUsers 批量查询用户在租户下是否可用；未查询到的用户一律返回 false。
func (s *Server) CheckUsers(ctx context.Context, req *authpb.CheckUsersRequest) (*authpb.CheckUsersResponse, error) {
	result := map[string]bool{}
	if req == nil {
		return &authpb.CheckUsersResponse{Active: result}, nil
	}
	for _, id := range req.GetUserIds() {
		result[id] = false
	}
	if s.states == nil || req.GetTenantId() == "" || len(result) == 0 {
		return &authpb.CheckUsersResponse{Active: result}, nil
	}
	ids := make([]string, 0, len(result))
	for id := range result {
		ids = append(ids, id)
	}
	active, err := s.states.UsersActive(ctx, req.GetTenantId(), ids)
	if err != nil {
		return &authpb.CheckUsersResponse{Active: result}, nil // fail closed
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
	if err := s.revocations.RevokeUser(ctx, req.GetTenantId(), req.GetUserId(), oidc.DefaultRevocationTTL); err != nil {
		slog.Error("grpc revoke tokens failed", "error", err, "tenant", req.GetTenantId(), "user", req.GetUserId())
		return nil, status.Error(codes.Unavailable, "revoke user tokens failed")
	}
	return &authpb.RevokeUserTokensResponse{Revoked: true}, nil
}

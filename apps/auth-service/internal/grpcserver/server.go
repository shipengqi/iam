// Package grpcserver 暴露 auth-service 的权威校验能力供内部服务同步调用。
// 管理面不得直接读取 auth-service 的表，必须经由本服务。
package grpcserver

import (
	"context"
	"log/slog"
	"strings"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	authpb "github.com/iam-platform/iam/packages/go/proto"
)

// 校验失败原因码，写入 ValidateTokenResponse.error_code 供调用方区分处理。
const (
	CodeTokenMissing      = "TOKEN_MISSING"
	CodeTokenInvalid      = "TOKEN_INVALID"
	CodeTokenExpired      = "TOKEN_EXPIRED"
	CodeTenantMissing     = "TENANT_MISSING"
	CodeTenantMismatch    = "TENANT_MISMATCH"
	CodeUserDisabled      = "USER_DISABLED"
	CodeStateUnavailable  = "STATE_UNAVAILABLE"
	CodeSessionNotFound   = "SESSION_NOT_FOUND"
)

// TokenVerifier 校验 JWT 签名与有效期，由 oidc.KeyManager 实现。
type TokenVerifier interface {
	VerifyToken(token string) (oidc.TokenClaims, error)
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
	verifier TokenVerifier
	sessions SessionStore
	states   StateReader
}

func NewServer(verifier TokenVerifier, sessions SessionStore, states StateReader) *Server {
	return &Server{verifier: verifier, sessions: sessions, states: states}
}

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

	claims, err := s.verifier.VerifyToken(req.GetToken())
	if err != nil {
		code := CodeTokenInvalid
		if strings.Contains(strings.ToLower(err.Error()), "expired") {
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

// Package credentialrevocation 提供 auth-service 本地的撤销投递 adapter：
// 把平台深模块的 Scope 展开为 oidc.RevocationStore + sso.Store 的写操作。
package credentialrevocation

import (
	"context"
	"errors"
	"time"

	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
)

// revocationsPort 是 oidc.RevocationStore 的写侧子集（duck typing，避免包环）。
type revocationsPort interface {
	RevokeUser(ctx context.Context, tenantID, userID string, ttl time.Duration) error
	RevokeSession(ctx context.Context, tenantID, sessionID string, ttl time.Duration) error
	RevokeJTI(ctx context.Context, jti string, ttl time.Duration) error
}

// sessionsPort 是 sso.Store 的会话删除子集。
type sessionsPort interface {
	DeleteUserSessions(ctx context.Context, tenantID, userID string) error
}

// RedisSink 把撤销动作写到本地 Redis 状态。
type RedisSink struct {
	revocations revocationsPort
	sessions    sessionsPort
}

// NewRedisSink 构造 adapter；任一依赖为 nil 时对应步骤 fail-closed。
func NewRedisSink(revocations revocationsPort, sessions sessionsPort) *RedisSink {
	return &RedisSink{revocations: revocations, sessions: sessions}
}

// RevokeUser 是关键步骤：未配置或底层失败一律返回 ErrUnavailable，绝不伪成功。
func (s *RedisSink) RevokeUser(ctx context.Context, scope platformcred.Scope, ttl time.Duration) error {
	if s == nil || s.revocations == nil || scope.TenantID == "" || scope.UserID == "" {
		return platformcred.ErrUnavailable
	}
	if err := s.revocations.RevokeUser(ctx, scope.TenantID, scope.UserID, ttl); err != nil {
		return err
	}
	return nil
}

// DeleteUserSessions 是非关键清理步骤，失败由平台模块内部 Reporter 聚合。
func (s *RedisSink) DeleteUserSessions(ctx context.Context, scope platformcred.Scope) error {
	if s == nil || s.sessions == nil || scope.TenantID == "" || scope.UserID == "" {
		return errors.New("credentialrevocation: session store not configured")
	}
	return s.sessions.DeleteUserSessions(ctx, scope.TenantID, scope.UserID)
}

// RevokeSession 撤销单个 SSO Session。
func (s *RedisSink) RevokeSession(ctx context.Context, scope platformcred.Scope, ttl time.Duration) error {
	if s == nil || s.revocations == nil || scope.TenantID == "" || scope.SessionID == "" {
		return errors.New("credentialrevocation: revocation store not configured")
	}
	return s.revocations.RevokeSession(ctx, scope.TenantID, scope.SessionID, ttl)
}

// RevokeJTI 撤销单个 access token。
func (s *RedisSink) RevokeJTI(ctx context.Context, scope platformcred.Scope, ttl time.Duration) error {
	if s == nil || s.revocations == nil || scope.JTI == "" {
		return errors.New("credentialrevocation: revocation store not configured")
	}
	return s.revocations.RevokeJTI(ctx, scope.JTI, ttl)
}

var _ platformcred.Sink = (*RedisSink)(nil)

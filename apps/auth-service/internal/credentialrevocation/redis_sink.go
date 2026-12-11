// Package credentialrevocation 提供 auth-service 本地的撤销投递 adapter：
// 把平台深模块的显式 Scope 展开为权威 DB 代际递增 + Redis 标记删除。
package credentialrevocation

import (
	"context"
	"errors"
	"time"

	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
)

// revocationsPort 是 oidc.RevocationStore 的写侧子集（duck typing，避免包环）。
type revocationsPort interface {
	RevokeUser(ctx context.Context, tenantID, userID string, ttl time.Duration) error
	RevokeSession(ctx context.Context, tenantID, sessionID string, ttl time.Duration) error
	RevokeFamily(ctx context.Context, tenantID, familyID string, ttl time.Duration) error
	RevokeJTI(ctx context.Context, jti string, ttl time.Duration) error
}

// sessionsPort 是 sso.Store 的会话删除子集。
// scope.SessionID 是公开会话句柄，因此按句柄删除；口令路径的 Delete 只服务
// 持有 Cookie 的调用方，不进撤销范围。
type sessionsPort interface {
	DeleteByHandle(ctx context.Context, tenantID, handle string) error
	DeleteUserSessions(ctx context.Context, tenantID, userID string) error
}

// RedisSink 把撤销动作写到权威 DB 与本地 Redis 状态。
type RedisSink struct {
	revocations revocationsPort
	sessions    sessionsPort
	bumper      credentialstate.Bumper
}

// NewRedisSink 构造 adapter。bumper 为 nil 时账号范围的关键步骤 fail-closed。
func NewRedisSink(revocations revocationsPort, sessions sessionsPort, bumpers ...credentialstate.Bumper) *RedisSink {
	s := &RedisSink{revocations: revocations, sessions: sessions}
	if len(bumpers) > 0 {
		s.bumper = bumpers[0]
	}
	return s
}

// BumpCredentialVersion 在身份所属域的账号权威记录中递增代际。
func (s *RedisSink) BumpCredentialVersion(ctx context.Context, scope platformcred.Scope) error {
	if s == nil || s.bumper == nil || scope.TenantID == "" || scope.UserID == "" {
		return platformcred.ErrUnavailable
	}
	return s.bumper.Bump(ctx, scope.TenantID, scope.UserID)
}

// RevokeUser 写用户标记作为审计/加速副本；权威失效由 BumpCredentialVersion 完成。
func (s *RedisSink) RevokeUser(ctx context.Context, scope platformcred.Scope, ttl time.Duration) error {
	if s == nil || s.revocations == nil || scope.TenantID == "" || scope.UserID == "" {
		return platformcred.ErrUnavailable
	}
	return s.revocations.RevokeUser(ctx, scope.TenantID, scope.UserID, ttl)
}

// DeleteUserSessions 是非关键清理步骤，失败由平台模块内部 Reporter 聚合。
func (s *RedisSink) DeleteUserSessions(ctx context.Context, scope platformcred.Scope) error {
	if s == nil || s.sessions == nil || scope.TenantID == "" || scope.UserID == "" {
		return errors.New("credentialrevocation: session store not configured")
	}
	return s.sessions.DeleteUserSessions(ctx, scope.TenantID, scope.UserID)
}

// DeleteSession 删除单个可信会话（默认退出不触碰其他设备）。
func (s *RedisSink) DeleteSession(ctx context.Context, scope platformcred.Scope) error {
	if s == nil || s.sessions == nil || scope.TenantID == "" || scope.SessionID == "" {
		return errors.New("credentialrevocation: session store not configured")
	}
	return s.sessions.DeleteByHandle(ctx, scope.TenantID, scope.SessionID)
}

func (s *RedisSink) RevokeSession(ctx context.Context, scope platformcred.Scope, ttl time.Duration) error {
	if s == nil || s.revocations == nil || scope.TenantID == "" || scope.SessionID == "" {
		return errors.New("credentialrevocation: revocation store not configured")
	}
	return s.revocations.RevokeSession(ctx, scope.TenantID, scope.SessionID, ttl)
}

func (s *RedisSink) RevokeFamily(ctx context.Context, scope platformcred.Scope, ttl time.Duration) error {
	if s == nil || s.revocations == nil || scope.TenantID == "" || scope.FamilyID == "" {
		return errors.New("credentialrevocation: revocation store not configured")
	}
	return s.revocations.RevokeFamily(ctx, scope.TenantID, scope.FamilyID, ttl)
}

func (s *RedisSink) RevokeJTI(ctx context.Context, scope platformcred.Scope, ttl time.Duration) error {
	if s == nil || s.revocations == nil || scope.JTI == "" {
		return errors.New("credentialrevocation: revocation store not configured")
	}
	return s.revocations.RevokeJTI(ctx, scope.JTI, ttl)
}

var _ platformcred.Sink = (*RedisSink)(nil)

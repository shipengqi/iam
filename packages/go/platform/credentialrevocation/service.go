package credentialrevocation

import (
	"context"
	"time"
)

// service 实现顺序与失败策略：关键步骤 fail-fast，非关键步骤全部尝试并内部聚合。
type service struct {
	sink     Sink
	reporter Reporter
	ttl      time.Duration
}

// Revoke 建立「该主体此前签发的凭据全部失效」的安全不变量。
//
// 顺序不可交换：user 级标记（或仅 JTI 场景的 jti 标记）先落地，读端即可按
// iat <= marker 拒绝此前 token；随后才是 session 删除与精确标记清理。
// 关键步骤失败立即返回精确 503，不执行后续步骤；非关键步骤失败只经 Reporter 记录。
func (s *service) Revoke(ctx context.Context, scope Scope) error {
	if scope.TenantID == "" || (scope.UserID == "" && scope.JTI == "") {
		return UnavailableError(scope, "validate", ErrInvalidScope)
	}

	critical := StepRevokeUser
	if scope.UserID == "" {
		critical = StepRevokeJTI
	}
	if s.sink == nil {
		return UnavailableError(scope, critical, ErrUnavailable)
	}

	if err := s.runCritical(ctx, scope, critical); err != nil {
		return UnavailableError(scope, critical, err)
	}

	// 非关键步骤：全部尝试，不过早退出；失败只内部聚合——调用方零分支。
	s.runSecondary(ctx, scope, critical)
	return nil
}

// runCritical 执行唯一关键步骤，失败原样返回给 Revoke 映射为 503。
func (s *service) runCritical(ctx context.Context, scope Scope, critical string) error {
	if critical == StepRevokeJTI {
		return s.sink.RevokeJTI(ctx, scope, s.ttl)
	}
	return s.sink.RevokeUser(ctx, scope, s.ttl)
}

// runSecondary 尝试所有非关键清理步骤；criticalJTI 为真时跳过重复的 JTI 步骤。
func (s *service) runSecondary(ctx context.Context, scope Scope, critical string) {
	if err := s.sink.DeleteUserSessions(ctx, scope); err != nil {
		s.reporter.Degraded(ctx, scope, StepDeleteSessions, err)
	}
	if scope.SessionID != "" {
		if err := s.sink.RevokeSession(ctx, scope, s.ttl); err != nil {
			s.reporter.Degraded(ctx, scope, StepRevokeSession, err)
		}
	}
	if scope.JTI != "" && critical != StepRevokeJTI {
		if err := s.sink.RevokeJTI(ctx, scope, s.ttl); err != nil {
			s.reporter.Degraded(ctx, scope, StepRevokeJTI, err)
		}
	}
}

var _ SubjectRevocation = (*service)(nil)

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

// Revoke 按显式 Target 建立对应范围的安全不变量。
// 关键步骤失败立即返回精确 503，不执行后续步骤；非关键步骤失败只经 Reporter 记录。
func (s *service) Revoke(ctx context.Context, scope Scope) error {
	critical, secondary, err := stepsFor(scope)
	if err != nil {
		return UnavailableError(scope, "validate", err)
	}
	if s.sink == nil {
		return UnavailableError(scope, critical[0], ErrUnavailable)
	}
	for _, step := range critical {
		if err := s.runStep(ctx, scope, step); err != nil {
			return UnavailableError(scope, step, err)
		}
	}
	for _, step := range secondary {
		if err := s.runStep(ctx, scope, step); err != nil {
			s.reporter.Degraded(ctx, scope, step, err)
		}
	}
	return nil
}

// stepsFor 是唯一的范围展开点：Target 决定关键/非关键步骤，UserID 不参与选择。
func stepsFor(scope Scope) (critical, secondary []string, err error) {
	if scope.TenantID == "" {
		return nil, nil, ErrInvalidScope
	}
	switch scope.Target {
	case TargetAccount:
		if scope.UserID == "" {
			return nil, nil, ErrInvalidScope
		}
		// 先递增权威代际，再写用户标记：两步均关键，任何失败都返回 503，
		// 不存在「只写 Redis 标记、DB 未递增」的半提交被当成成功。
		critical = []string{StepBumpCredentialVersion, StepRevokeUser}
		secondary = []string{StepDeleteSessions}
	case TargetSession:
		if scope.SessionID == "" {
			return nil, nil, ErrInvalidScope
		}
		critical = []string{StepRevokeSession}
		secondary = []string{StepDeleteSession}
	case TargetFamily:
		if scope.FamilyID == "" {
			return nil, nil, ErrInvalidScope
		}
		critical = []string{StepRevokeFamily}
	case TargetToken:
		if scope.JTI == "" {
			return nil, nil, ErrInvalidScope
		}
		critical = []string{StepRevokeJTI}
	default:
		return nil, nil, ErrInvalidScope
	}
	// 精确附属目标只在对应字段存在时展开，且已作为关键步骤的不再重复。
	if scope.SessionID != "" && scope.Target != TargetSession {
		secondary = append(secondary, StepRevokeSession)
	}
	if scope.FamilyID != "" && scope.Target != TargetFamily {
		secondary = append(secondary, StepRevokeFamily)
	}
	if scope.JTI != "" && scope.Target != TargetToken {
		secondary = append(secondary, StepRevokeJTI)
	}
	return critical, secondary, nil
}

func (s *service) runStep(ctx context.Context, scope Scope, step string) error {
	switch step {
	case StepBumpCredentialVersion:
		return s.sink.BumpCredentialVersion(ctx, scope)
	case StepRevokeUser:
		return s.sink.RevokeUser(ctx, scope, s.ttl)
	case StepDeleteSessions:
		return s.sink.DeleteUserSessions(ctx, scope)
	case StepDeleteSession:
		return s.sink.DeleteSession(ctx, scope)
	case StepRevokeSession:
		return s.sink.RevokeSession(ctx, scope, s.ttl)
	case StepRevokeFamily:
		return s.sink.RevokeFamily(ctx, scope, s.ttl)
	case StepRevokeJTI:
		return s.sink.RevokeJTI(ctx, scope, s.ttl)
	default:
		return ErrInvalidScope
	}
}

var _ SubjectRevocation = (*service)(nil)

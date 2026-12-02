package credentialrevocation

import (
	"context"
	"log/slog"
	"time"
)

// 撤销步骤的稳定名称，供 MemorySink.SetFail / Reporter.Degraded 使用。
const (
	StepBumpCredentialVersion = "bump_credential_version"
	StepRevokeUser            = "revoke_user"
	StepDeleteSessions        = "delete_sessions"
	StepDeleteSession         = "delete_session"
	StepRevokeSession         = "revoke_session"
	StepRevokeFamily          = "revoke_family"
	StepRevokeJTI             = "revoke_jti"
)

// Sink 是 module 内部的撤销动作 port；调用方看不到它。
//
// 三个真实 adapter：
//   - RedisSink  （auth-service，写 oidc.RevocationStore + sso.Store）
//   - GRPCSink   （admin-apiserver，跨服务投递到 auth-service）
//   - MemorySink （测试，可注入每步真实失败并记录调用顺序）
type Sink interface {
	// BumpCredentialVersion 在权威账号记录中递增凭据代际——账号范围的关键步骤。
	BumpCredentialVersion(ctx context.Context, s Scope) error
	// RevokeUser 写 user 级撤销标记（代际递增的加速/审计副本）——关键步骤。
	RevokeUser(ctx context.Context, s Scope, ttl time.Duration) error
	// 以下为非关键清理步骤：失败由 Reporter 内部聚合，不向调用方返回。
	DeleteUserSessions(ctx context.Context, s Scope) error
	DeleteSession(ctx context.Context, s Scope) error
	RevokeSession(ctx context.Context, s Scope, ttl time.Duration) error
	RevokeFamily(ctx context.Context, s Scope, ttl time.Duration) error
	RevokeJTI(ctx context.Context, s Scope, ttl time.Duration) error
}

// Reporter 是内部 seam：承载非关键步骤失败的日志/指标/告警。
type Reporter interface {
	Degraded(ctx context.Context, s Scope, step string, err error)
}

// SlogReporter 是生产 Reporter：结构化日志记录降级，不向调用方返回错误。
type SlogReporter struct{}

// Degraded 记录一次非关键清理失败。
func (SlogReporter) Degraded(_ context.Context, s Scope, step string, err error) {
	slog.Warn("credential revocation cleanup degraded",
		"step", step, "tenant", s.TenantID, "user", s.UserID,
		"reason", string(s.Reason), "error", err)
}

var _ Reporter = SlogReporter{}

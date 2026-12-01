package onetime

import (
	"context"
	"errors"
	"time"
)

// ErrTransientConflict 表示后端发生可重试的并发冲突（如 CAS 失败）。
//
// 只有它的实例会被 Credential 重试；重试耗尽得到 OutcomeConflict（带错误），
// 而不是 OutcomeNotFound。领域 adapter 绝不能把 Conflict 映射为「码不存在」。
var ErrTransientConflict = errors.New("onetime: transient conflict")

// Backend 是 module 内部的存储 port，领域 adapter 看不到它。
//
// GetDel 返回 (value, found, err)：
//   - err != nil            -> Credential 映射为 Unavailable（ErrTransientConflict 实例除外）
//   - found == false        -> Credential 映射为 NotFound
//   - found == true         -> Credential JSON 解码到 out，映射为 Consumed
//
// 三个 adapter：RedisBackend（生产）/ MemoryBackend（测试）/ ConflictBackend（契约测试注入）。
type Backend interface {
	Set(ctx context.Context, key string, value []byte, ttl time.Duration) error
	GetDel(ctx context.Context, key string) (value []byte, found bool, err error)
	// Del 无条件删除（已不存在视为成功）。它服务于「同次事务已完成验证、交付后
	// 立即作废」：验证事实可以在短窗口内恢复，但不能在交付后继续重放。
	Del(ctx context.Context, key string) error
}

package onetime

import (
	"context"
	"sync"
	"time"
)

// ConflictBackend 仅供契约测试：可编程「n 次瞬时冲突后成功」或「恒定错误」。
// 写入委托给内部 MemoryBackend，因此用 New(...) 构造的 Credential 可直接 Issue。
type ConflictBackend struct {
	mu        sync.Mutex
	remaining int
	err       error
	calls     int
	memory    *MemoryBackend
}

// NewConflictBackend 构造冲突注入后端。
// conflicts>0 时前 conflicts 次 GetDel 返回 ErrTransientConflict；
// err != nil 时所有 GetDel 恒定返回该错误（优先于 conflicts）。
func NewConflictBackend(conflicts int, err error) *ConflictBackend {
	if conflicts < 0 {
		conflicts = 0
	}
	return &ConflictBackend{remaining: conflicts, err: err, memory: NewMemoryBackend()}
}

// Set 委托内存后端写入。
func (b *ConflictBackend) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	return b.memory.Set(ctx, key, value, ttl)
}

// GetDel 按编程结果返回冲突、错误或真实内存条目。
func (b *ConflictBackend) GetDel(ctx context.Context, key string) ([]byte, bool, error) {
	b.mu.Lock()
	b.calls++
	if b.err != nil {
		err := b.err
		b.mu.Unlock()
		return nil, false, err
	}
	if b.remaining > 0 {
		b.remaining--
		b.mu.Unlock()
		return nil, false, ErrTransientConflict
	}
	b.mu.Unlock()
	return b.memory.GetDel(ctx, key)
}

// Calls 返回 GetDel 被调用的总次数，供「冲突重试后成功」断言次数。
func (b *ConflictBackend) Calls() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.calls
}

// Del 委托内存后端删除。
func (b *ConflictBackend) Del(ctx context.Context, key string) error {
	return b.memory.Del(ctx, key)
}

var _ Backend = (*ConflictBackend)(nil)

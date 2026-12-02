package onetime

import (
	"context"
	"errors"
	"sync"
	"time"
)

type memoryEntry struct {
	value     []byte
	expiresAt time.Time
}

// MemoryBackend 是测试/本地后端：mutex + 过期时间，Take 时无条件删除，杜绝重放。
type MemoryBackend struct {
	mu   sync.Mutex
	data map[string]memoryEntry
}

// NewMemoryBackend 构造空的内存后端。
func NewMemoryBackend() *MemoryBackend { return &MemoryBackend{data: map[string]memoryEntry{}} }

// Set 写入副本并设置过期时间。
func (b *MemoryBackend) Set(_ context.Context, key string, value []byte, ttl time.Duration) error {
	if b == nil {
		return errors.New("onetime: memory backend not configured")
	}
	if key == "" {
		return errors.New("onetime: empty key")
	}
	if ttl <= 0 {
		return errors.New("onetime: non-positive ttl")
	}
	copied := make([]byte, len(value))
	copy(copied, value)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.data == nil {
		b.data = map[string]memoryEntry{}
	}
	b.data[key] = memoryEntry{value: copied, expiresAt: time.Now().Add(ttl)}
	return nil
}

// GetDel 无条件删除后判定存在性与过期，返回语义与 Redis GETDEL 一致。
func (b *MemoryBackend) GetDel(_ context.Context, key string) ([]byte, bool, error) {
	if b == nil {
		return nil, false, errors.New("onetime: memory backend not configured")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	e, ok := b.data[key]
	delete(b.data, key) // 无论是否过期都删除，杜绝重放
	if !ok || time.Now().After(e.expiresAt) {
		return nil, false, nil
	}
	out := make([]byte, len(e.value))
	copy(out, e.value)
	return out, true, nil
}

// SetAt 以显式过期时间写入，供契约测试精确制造「已过期」条目。
func (b *MemoryBackend) SetAt(key string, value []byte, expiresAt time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.data == nil {
		b.data = map[string]memoryEntry{}
	}
	copied := make([]byte, len(value))
	copy(copied, value)
	b.data[key] = memoryEntry{value: copied, expiresAt: expiresAt}
}

var _ Backend = (*MemoryBackend)(nil)

// Del 无条件删除条目。
func (b *MemoryBackend) Del(_ context.Context, key string) error {
	if b == nil {
		return errors.New("onetime: memory backend not configured")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.data, key)
	return nil
}

func (b *MemoryBackend) Get(_ context.Context, key string) ([]byte, bool, error) {
	if b == nil {
		return nil, false, errors.New("onetime: memory backend not configured")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	e, ok := b.data[key]
	if !ok || time.Now().After(e.expiresAt) {
		return nil, false, nil
	}
	return append([]byte(nil), e.value...), true, nil
}

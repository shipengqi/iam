package tenantadmission

import (
	"context"
	"sync"

	"github.com/iam-platform/iam/packages/go/domain"
)

// MemoryTenantSource 是测试/内存 ConfigSource。
// 允许直接注入配置/地域/版本，并可注入 loadErr/versionErr 模拟 DB 故障；
// LoadCalls/VersionCalls 计数用于断言缓存新鲜度行为。
type MemoryTenantSource struct {
	mu           sync.Mutex
	data         map[string]TenantSnapshot
	loadErr      error
	versionErr   error
	LoadCalls    int
	VersionCalls int
}

// NewMemoryTenantSource 构造空的内存数据源。
func NewMemoryTenantSource() *MemoryTenantSource {
	return &MemoryTenantSource{data: map[string]TenantSnapshot{}}
}

// Set 注入某个租户的快照（覆盖同名记录）。
func (m *MemoryTenantSource) Set(tenantID string, snap TenantSnapshot) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data[tenantID] = snap
}

// SetLoadErr 注入完整读取错误；传 nil 清除。
func (m *MemoryTenantSource) SetLoadErr(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loadErr = err
}

// SetVersionErr 注入版本对账错误；传 nil 清除。
func (m *MemoryTenantSource) SetVersionErr(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.versionErr = err
}

// CallCounts 返回 (LoadCalls, VersionCalls)，供测试在并发安全的前提下断言。
func (m *MemoryTenantSource) CallCounts() (int, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.LoadCalls, m.VersionCalls
}

// Load 返回注入的快照；未注册的租户返回 ErrNotFound。
func (m *MemoryTenantSource) Load(_ context.Context, tenantID string) (TenantSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.LoadCalls++
	if m.loadErr != nil {
		return TenantSnapshot{}, m.loadErr
	}
	snap, ok := m.data[tenantID]
	if !ok {
		return TenantSnapshot{}, ErrNotFound
	}
	return snap, nil
}

// LoadVersion 返回注入快照的版本；未注册的租户返回 ErrNotFound。
func (m *MemoryTenantSource) LoadVersion(_ context.Context, tenantID string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.VersionCalls++
	if m.versionErr != nil {
		return 0, m.versionErr
	}
	snap, ok := m.data[tenantID]
	if !ok {
		return 0, ErrNotFound
	}
	return snap.PolicyVersion, nil
}

// DefaultSnapshot 返回一份使用安全基线默认配置的快照，便于测试快速构造。
func DefaultSnapshot(region string, version int64) TenantSnapshot {
	return TenantSnapshot{Config: domain.DefaultTenantConfig(), Region: region, PolicyVersion: version, Status: "active"}
}

var _ ConfigSource = (*MemoryTenantSource)(nil)

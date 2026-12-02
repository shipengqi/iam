package tenantadmission

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/response"
)

// DefaultCacheTTL 是租户配置缓存的新鲜度上限。
// 它兑现了 HANDOFF.md 声称却缺失的兜底：version 对账失败时，缓存最多存活 30s。
const DefaultCacheTTL = 30 * time.Second

// DefaultPolicyVersion 是 policy_version 的归一化基线：DB 中 0 表示「未初始化」，
// 语义等同 1。归一化只在本 module 的 Admit 出口发生一次。
const DefaultPolicyVersion int64 = 1

// cacheTTLEnv 允许部署侧调整缓存新鲜度上限（秒）。
const cacheTTLEnv = "TENANT_ADMISSION_CACHE_TTL_SECONDS"

// CacheTTLFromEnv 读取 TENANT_ADMISSION_CACHE_TTL_SECONDS。
// 未设置、非法值或 <= 0 时回退 DefaultCacheTTL。
func CacheTTLFromEnv() time.Duration {
	raw := strings.TrimSpace(os.Getenv(cacheTTLEnv))
	if raw == "" {
		return DefaultCacheTTL
	}
	seconds, err := strconv.Atoi(raw)
	if err != nil || seconds <= 0 {
		return DefaultCacheTTL
	}
	return time.Duration(seconds) * time.Second
}

type cacheEntry struct {
	snap     TenantSnapshot
	loadedAt time.Time
}

// Service 是 TenantAdmission 的生产实现。
// 地域判定、缓存新鲜度（version 对账 + TTL）、变更失效与 fail-closed 映射全部在此。
type Service struct {
	source    ConfigSource
	ownRegion string
	ttl       time.Duration
	now       func() time.Time
	mu        sync.RWMutex
	cache     map[string]cacheEntry
}

// NewService 构造生产实现。ownRegion 来自 AUTH_REGION，空表示不设地域限制。
// ttl <= 0 时依次使用 env TENANT_ADMISSION_CACHE_TTL_SECONDS、DefaultCacheTTL。
//
// source 为 nil 属装配错误，启动期直接 panic：旧实现会退到 MemoryTenantSource，
// 于是 Load 得到 ErrNotFound 后返回默认配置——一条静默放行的降级路径。
func NewService(source ConfigSource, ownRegion string, ttl time.Duration) *Service {
	if source == nil {
		panic("tenantadmission: config source is required")
	}
	if ttl <= 0 {
		ttl = CacheTTLFromEnv()
	}
	return &Service{
		source:    source,
		ownRegion: strings.ToLower(strings.TrimSpace(ownRegion)),
		ttl:       ttl,
		now:       time.Now,
		cache:     map[string]cacheEntry{},
	}
}

// Admit 完成一次准入决策：先保证新鲜度，再基于同一份快照做地域判定。
// 任何错误都不可降级，调用方必须原样上抛。
//
// policy_version 的 0 -> DefaultPolicyVersion 归一化只在这里发生：它是本 module
// 对外的唯一出口，因此调用方永远不需要为「DB 里是 0」写补丁。
func (s *Service) Admit(ctx context.Context, tenantID string) (*Admission, error) {
	if strings.TrimSpace(tenantID) == "" {
		// fail-closed：无租户上下文时无法做地域判定，旧实现退回默认配置放行。
		// 收紧为 400，不查库、不触碰任何数据源。
		return nil, TenantRequiredDenial()
	}
	snap, err := s.loadFresh(ctx, tenantID)
	if err != nil {
		return nil, denyForSourceError(err)
	}
	if err := s.checkLifecycle(snap); err != nil {
		return nil, err
	}
	if err := s.checkRegion(snap); err != nil {
		return nil, err
	}
	return NewAdmission(snap.Config, snap.Region, normalizePolicyVersion(snap.PolicyVersion)), nil
}

// denyForSourceError 把数据源事实转为稳定机器码。精确 *APIError 原样上抛；
// 不存在/删除是确定性业务拒绝，其余无法确认的状态一律 503。
func denyForSourceError(err error) error {
	if apiErr, ok := err.(*response.APIError); ok {
		return apiErr
	}
	switch {
	case errors.Is(err, ErrTenantDeleted):
		return TenantDeletedDenial()
	case errors.Is(err, ErrNotFound):
		return TenantNotFoundDenial()
	default:
		return UnavailableDenial()
	}
}

// checkLifecycle 是生命周期准入的唯一位置。只有 active（以及兼容旧快照的空值）
// 可以进入后续鉴权；任何明确的非 active 状态都 fail-closed，不读取旧配置。
func (s *Service) checkLifecycle(snap TenantSnapshot) error {
	if snap.Status == "" || snap.Status == "active" {
		return nil
	}
	return TenantDisabledDenial(snap.Status)
}

// normalizePolicyVersion 把「未初始化」的 0 归一化为基线版本。
// 缓存条目里保存的仍是数据源原始值，version 对账因此始终在同一表示域内比较。
func normalizePolicyVersion(version int64) int64 {
	if version <= 0 {
		return DefaultPolicyVersion
	}
	return version
}

// Invalidate 主动删除该租户缓存条目（变更失效的辅助手段）。
func (s *Service) Invalidate(tenantID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.cache, tenantID)
}

// loadFresh 实现三级新鲜度：
//  1. 缓存条目未过期 + LoadVersion 对账一致 -> 直接用缓存；
//  2. 版本变化或版本查询失败 -> 完整 Load；
//  3. 完整 Load 失败时，仅当缓存仍新鲜才读缓存；否则返回错误交给 Admit 转 503。
func (s *Service) loadFresh(ctx context.Context, tenantID string) (TenantSnapshot, error) {
	// 空租户由 Admit 在入口拒绝；这里再守一次，防止 module 内部新增调用点绕过。
	if strings.TrimSpace(tenantID) == "" {
		return TenantSnapshot{}, TenantRequiredDenial()
	}

	now := s.now()
	s.mu.RLock()
	cached, ok := s.cache[tenantID]
	s.mu.RUnlock()
	fresh := ok && now.Sub(cached.loadedAt) < s.ttl
	if fresh {
		version, verr := s.source.LoadVersion(ctx, tenantID)
		if verr == nil && version == cached.snap.PolicyVersion {
			return cached.snap, nil
		}
		// 版本变化或对账失败 -> 走完整重载，不携带旧地域作为决策依据。
	}

	snap, err := s.source.Load(ctx, tenantID)
	if err != nil {
		// 不存在/删除是权威事实，不能因为有新鲜缓存就继续放行。
		lifecycleDenied := errors.Is(err, ErrNotFound) || errors.Is(err, ErrTenantDeleted)
		if fresh && !lifecycleDenied {
			// 其他读取故障仍可降级读缓存；地域/生命周期由该快照继续判定。
			return cached.snap, nil
		}
		return TenantSnapshot{}, err
	}

	s.mu.Lock()
	s.cache[tenantID] = cacheEntry{snap: snap, loadedAt: s.now()}
	s.mu.Unlock()
	return snap, nil
}

// checkRegion 是地域决策的唯一位置。所有快照分支（缓存命中、默认配置、
// DB 降级）都必须在 Admit 中经过这里，任何分支都逃不过 gate。
func (s *Service) checkRegion(snap TenantSnapshot) error {
	if s.ownRegion != "" && snap.Region != "" && !strings.EqualFold(s.ownRegion, snap.Region) {
		return RegionDenial()
	}
	return nil
}

var _ TenantAdmission = (*Service)(nil)

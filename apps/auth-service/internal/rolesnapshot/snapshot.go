// Package rolesnapshot 为 gRPC ValidateToken 提供进程内的用户角色快照。
//
// 设计边界（对应 ARCHITECTURE §6.3 的「策略内存化」权衡）：
//   - 用户启用状态（UserActive）不在这里，仍由 StateReader 走 DB 直读——
//     「停用立即生效」是已端到端验证的安全保证，不因内存化退化。
//   - 角色判定从每次 ValidateToken 查 role_bindings + roles 改为读进程内快照；
//     快照按租户缓存，TTL 兜底 + MQ policy.changed 主动失效。
//   - fail-closed：快照加载失败返回精确 503 *APIError，绝不降级用 token 里的
//     旧角色放行；用户无角色是合法空结果，与「加载失败」严格区分。
package rolesnapshot

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/response"
)

// Source 是全租户角色映射的加载 port。
// 生产由 GormSource 实现；测试用内存实现。它只回答「读到了什么」，
// 不做缓存、不做 TTL、不做失效——那些都在本 module 内。
type Source interface {
	LoadTenantRoles(ctx context.Context, tenantID string) (map[string][]string, error)
}

// Service 持有按租户隔离的角色快照。
type Service struct {
	source Source
	ttl    time.Duration
	now    func() time.Time

	mu       sync.Mutex
	entries  map[string]*entry
	loadingC map[string]chan struct{} // 同一租户并发只放一个加载请求，其余等待
}

type entry struct {
	roles    map[string][]string
	loadedAt time.Time
}

// New 构造快照服务；ttl <= 0 时用默认 30s。
func New(source Source, ttl time.Duration) *Service {
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	return &Service{
		source: source, ttl: ttl, now: time.Now,
		entries: map[string]*entry{}, loadingC: map[string]chan struct{}{},
	}
}

// RolesFor 返回用户在租户内的角色 code。
// 快照新鲜时直接读；过期/未加载时同步加载一次（同租户并发合并为一次）。
func (s *Service) RolesFor(ctx context.Context, tenantID, userID string) ([]string, error) {
	if s == nil || s.source == nil {
		return nil, unavailable()
	}
	if tenantID == "" || userID == "" {
		return nil, unavailable()
	}

	if roles, ok := s.fresh(tenantID); ok {
		return copyRoles(roles[userID]), nil
	}

	s.mu.Lock()
	if done, loading := s.loadingC[tenantID]; loading {
		s.mu.Unlock()
		select {
		case <-done:
		case <-ctx.Done():
			return nil, unavailable()
		}
		if roles, ok := s.fresh(tenantID); ok {
			return copyRoles(roles[userID]), nil
		}
		return nil, unavailable() // 加载失败：等待者也 fail-closed
	}
	done := make(chan struct{})
	s.loadingC[tenantID] = done
	s.mu.Unlock()

	loaded, err := s.source.LoadTenantRoles(ctx, tenantID)
	var snapshot map[string][]string
	if err == nil {
		snapshot = make(map[string][]string, len(loaded))
		for user, roles := range loaded {
			snapshot[user] = append([]string(nil), roles...)
		}
		// 先写快照再清加载标志：确保后续请求 fresh() 一定读到刚加载的数据。
		s.mu.Lock()
		s.entries[tenantID] = &entry{roles: snapshot, loadedAt: s.now()}
		s.mu.Unlock()
	}
	s.mu.Lock()
	delete(s.loadingC, tenantID)
	s.mu.Unlock()
	close(done)

	if err != nil {
		return nil, unavailable() // 底层错误只记日志（由调用方），不回吐给客户端
	}
	return copyRoles(snapshot[userID]), nil
}

// fresh 返回未过期的租户快照。
func (s *Service) fresh(tenantID string) (map[string][]string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[tenantID]
	if !ok || e == nil {
		return nil, false
	}
	if s.now().Sub(e.loadedAt) >= s.ttl {
		return nil, false
	}
	return e.roles, true
}

// Invalidate 主动删除租户快照，供 MQ policy.changed 消费者调用。
func (s *Service) Invalidate(tenantID string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	delete(s.entries, tenantID)
	s.mu.Unlock()
}

func copyRoles(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	return append([]string(nil), in...)
}

// unavailable 构造精确 *APIError：ValidateToken 会用 CodeStateUnavailable 拒绝。
// 详情只写稳定文案，不回吐底层 DSN / 地址等敏感信息（沿用既有的泄漏防护约定）。
func unavailable() error {
	return &response.APIError{
		HTTPStatus: http.StatusServiceUnavailable,
		Code:       response.CodeStateUnavailable,
		Message:    "role snapshot unavailable",
	}
}

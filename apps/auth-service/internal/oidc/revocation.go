package oidc

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// DefaultRevocationTTL 是撤销标记的保留时间。access token 默认 15 分钟，
// 保留 1 小时可覆盖最长有效期与时钟偏差；过期 token 本身也无法再通过验签。
const DefaultRevocationTTL = time.Hour

var (
	// ErrTokenRevoked 表示 token 已被显式撤销（登出/改密/停用）。
	ErrTokenRevoked = errors.New("oidc: token revoked")
	// ErrRevocationUnavailable 表示撤销状态查询失败；此时必须 fail closed。
	ErrRevocationUnavailable = errors.New("oidc: revocation store unavailable")
)

// RevocationStore 提供 access token 的即时撤销状态。
// jti 撤销单个 token；sid / user 用"撤销时间点"拒绝此前签发的所有 token，
// 同时允许撤销后重新登录签发的 token（按 iat 比较）。
type RevocationStore interface {
	IsRevoked(ctx context.Context, claims TokenClaims) (bool, error)
	RevokeJTI(ctx context.Context, jti string, ttl time.Duration) error
	RevokeSession(ctx context.Context, tenantID, sessionID string, ttl time.Duration) error
	RevokeUser(ctx context.Context, tenantID, userID string, ttl time.Duration) error
}

const (
	jtiRevokedKey    = "iam:token-revoked:jti:"
	sidRevokedPrefix = "iam:token-revoked:sid:"
	userRevokedKey   = "iam:token-revoked:user:"
)

func sidRevokedKey(tenantID, sid string) string {
	return fmt.Sprintf("%s%s:%s", sidRevokedPrefix, tenantID, sid)
}

func userRevokedStoreKey(tenantID, userID string) string {
	return fmt.Sprintf("%s%s:%s", userRevokedKey, tenantID, userID)
}

// revokedAfter 判断 token 是否早于撤销时间点签发。iat 与撤销时间统一换算成毫秒，
// 避免同秒内的并发登录/登出误判。
func revokedAfter(issuedAt int64, revokedAtMillis int64) bool {
	return issuedAt*1000 <= revokedAtMillis
}

// RedisRevocationStore 用 Redis 跨进程共享撤销状态，供多实例 auth-service 使用。
type RedisRevocationStore struct {
	rdb *redis.Client
}

func NewRedisRevocationStore(rdb *redis.Client) *RedisRevocationStore {
	return &RedisRevocationStore{rdb: rdb}
}

var _ RevocationStore = (*RedisRevocationStore)(nil)

func (s *RedisRevocationStore) RevokeJTI(ctx context.Context, jti string, ttl time.Duration) error {
	if s == nil || s.rdb == nil || jti == "" {
		return ErrRevocationUnavailable
	}
	if ttl <= 0 {
		ttl = DefaultRevocationTTL
	}
	return s.rdb.Set(ctx, jtiRevokedKey+jti, "1", ttl).Err()
}

func (s *RedisRevocationStore) RevokeSession(ctx context.Context, tenantID, sessionID string, ttl time.Duration) error {
	if s == nil || s.rdb == nil || tenantID == "" || sessionID == "" {
		return ErrRevocationUnavailable
	}
	if ttl <= 0 {
		ttl = DefaultRevocationTTL
	}
	return s.rdb.Set(ctx, sidRevokedKey(tenantID, sessionID), time.Now().UnixMilli(), ttl).Err()
}

func (s *RedisRevocationStore) RevokeUser(ctx context.Context, tenantID, userID string, ttl time.Duration) error {
	if s == nil || s.rdb == nil || tenantID == "" || userID == "" {
		return ErrRevocationUnavailable
	}
	if ttl <= 0 {
		ttl = DefaultRevocationTTL
	}
	return s.rdb.Set(ctx, userRevokedStoreKey(tenantID, userID), time.Now().UnixMilli(), ttl).Err()
}

func (s *RedisRevocationStore) IsRevoked(ctx context.Context, claims TokenClaims) (bool, error) {
	if s == nil || s.rdb == nil {
		return false, ErrRevocationUnavailable
	}
	if claims.JTI != "" {
		n, err := s.rdb.Exists(ctx, jtiRevokedKey+claims.JTI).Result()
		if err != nil {
			return false, err
		}
		if n > 0 {
			return true, nil
		}
	}
	if claims.TenantID != "" && claims.SessionID != "" {
		revoked, err := s.revokedAt(ctx, sidRevokedKey(claims.TenantID, claims.SessionID), claims.IssuedAt)
		if err != nil || revoked {
			return revoked, err
		}
	}
	if claims.TenantID != "" && claims.Subject != "" {
		return s.revokedAt(ctx, userRevokedStoreKey(claims.TenantID, claims.Subject), claims.IssuedAt)
	}
	return false, nil
}

func (s *RedisRevocationStore) revokedAt(ctx context.Context, key string, issuedAt int64) (bool, error) {
	raw, err := s.rdb.Get(ctx, key).Result()
	if errors.Is(err, redis.Nil) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	marker, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return false, err
	}
	return revokedAfter(issuedAt, marker), nil
}

// MemoryRevocationStore 进程内实现，供单测与本地开发使用。
type memoryRevocation struct {
	at  int64
	exp time.Time
}

type MemoryRevocationStore struct {
	mu       sync.RWMutex
	jtis     map[string]time.Time
	sessions map[string]memoryRevocation
	users    map[string]memoryRevocation
}

func NewMemoryRevocationStore() *MemoryRevocationStore {
	return &MemoryRevocationStore{
		jtis:     map[string]time.Time{},
		sessions: map[string]memoryRevocation{},
		users:    map[string]memoryRevocation{},
	}
}

var _ RevocationStore = (*MemoryRevocationStore)(nil)

func (s *MemoryRevocationStore) RevokeJTI(_ context.Context, jti string, ttl time.Duration) error {
	if s == nil || jti == "" {
		return ErrRevocationUnavailable
	}
	if ttl <= 0 {
		ttl = DefaultRevocationTTL
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.jtis[jti] = time.Now().Add(ttl)
	return nil
}

func (s *MemoryRevocationStore) RevokeSession(_ context.Context, tenantID, sessionID string, ttl time.Duration) error {
	if s == nil || tenantID == "" || sessionID == "" {
		return ErrRevocationUnavailable
	}
	if ttl <= 0 {
		ttl = DefaultRevocationTTL
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	s.sessions[tenantID+":"+sessionID] = memoryRevocation{at: now.UnixMilli(), exp: now.Add(ttl)}
	return nil
}

func (s *MemoryRevocationStore) RevokeUser(_ context.Context, tenantID, userID string, ttl time.Duration) error {
	if s == nil || tenantID == "" || userID == "" {
		return ErrRevocationUnavailable
	}
	if ttl <= 0 {
		ttl = DefaultRevocationTTL
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	s.users[tenantID+":"+userID] = memoryRevocation{at: now.UnixMilli(), exp: now.Add(ttl)}
	return nil
}

func (s *MemoryRevocationStore) IsRevoked(_ context.Context, claims TokenClaims) (bool, error) {
	if s == nil {
		return false, ErrRevocationUnavailable
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now()
	if exp, ok := s.jtis[claims.JTI]; ok && claims.JTI != "" && now.Before(exp) {
		return true, nil
	}
	if claims.TenantID != "" && claims.SessionID != "" {
		if marker, ok := s.sessions[claims.TenantID+":"+claims.SessionID]; ok && now.Before(marker.exp) && revokedAfter(claims.IssuedAt, marker.at) {
			return true, nil
		}
	}
	if claims.TenantID != "" && claims.Subject != "" {
		if marker, ok := s.users[claims.TenantID+":"+claims.Subject]; ok && now.Before(marker.exp) {
			return revokedAfter(claims.IssuedAt, marker.at), nil
		}
	}
	return false, nil
}

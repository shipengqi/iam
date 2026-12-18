package oidc

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/redis/go-redis/v9"
)

// DefaultRevocationTTL 必须覆盖租户可配置的最长 refresh 寿命，再加一天的
// 时钟偏差余量。会话/family 作废早于凭据过期消失会让未使用的长期凭据复活，
// 因此不能用短时 marker 承担正确性：refresh 上限一旦放宽而这里没跟上，
// 被作废的轮换链会在 marker 过期后重新可用。
const DefaultRevocationTTL = domain.MaxTokenRefreshTTL + 24*time.Hour

var (
	// ErrTokenExpired 表示 token 已超过有效期或签发时间异常。
	ErrTokenExpired = errors.New("oidc: token expired")
	// ErrAccountDisabled 表示主体账号已停用（同时可按 ErrTokenRevoked 识别）。
	ErrAccountDisabled = errors.New("oidc: account disabled")
	// ErrTokenRevoked 表示 token 已被显式撤销（登出/改密/停用）。
	ErrTokenRevoked = errors.New("oidc: token revoked")
	// ErrRevocationUnavailable 表示撤销状态查询失败；此时必须 fail closed。
	ErrRevocationUnavailable = errors.New("oidc: revocation store unavailable")
)

// RevocationStore 提供 token 与轮换链的即时撤销状态。
// JTI / SessionID / FamilyID 都是显式范围标记：命中即拒绝，不再用秒级 iat
// 与毫秒时间戳比较猜「撤销前签发」；全局代际由 credential_version 判定。
type RevocationStore interface {
	IsRevoked(ctx context.Context, claims TokenClaims) (bool, error)
	RevokeJTI(ctx context.Context, jti string, ttl time.Duration) error
	RevokeSession(ctx context.Context, tenantID, sessionID string, ttl time.Duration) error
	RevokeFamily(ctx context.Context, tenantID, familyID string, ttl time.Duration) error
	RevokeUser(ctx context.Context, tenantID, userID string, ttl time.Duration) error
}

const (
	jtiRevokedKey    = "iam:token-revoked:jti:"
	sidRevokedPrefix = "iam:token-revoked:sid:"
	familyPrefix     = "iam:token-revoked:family:"
	userRevokedKey   = "iam:token-revoked:user:"
)

func sidRevokedKey(tenantID, sid string) string {
	return fmt.Sprintf("%s%s:%s", sidRevokedPrefix, tenantID, sid)
}

func familyRevokedKey(tenantID, familyID string) string {
	return fmt.Sprintf("%s%s:%s", familyPrefix, tenantID, familyID)
}

func userRevokedStoreKey(tenantID, userID string) string {
	return fmt.Sprintf("%s%s:%s", userRevokedKey, tenantID, userID)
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
	return s.rdb.Set(ctx, sidRevokedKey(tenantID, sessionID), "1", ttl).Err()
}

func (s *RedisRevocationStore) RevokeFamily(ctx context.Context, tenantID, familyID string, ttl time.Duration) error {
	if s == nil || s.rdb == nil || tenantID == "" || familyID == "" {
		return ErrRevocationUnavailable
	}
	if ttl <= 0 {
		ttl = DefaultRevocationTTL
	}
	return s.rdb.Set(ctx, familyRevokedKey(tenantID, familyID), "1", ttl).Err()
}

// RevokeUser 仍写入用户标记供审计/加速；IsRevoked 不再读它——全局作废以
// credential_version 为唯一权威，避免同秒新登录被时间与毫秒 marker 误伤。
func (s *RedisRevocationStore) RevokeUser(ctx context.Context, tenantID, userID string, ttl time.Duration) error {
	if s == nil || s.rdb == nil || tenantID == "" || userID == "" {
		return ErrRevocationUnavailable
	}
	if ttl <= 0 {
		ttl = DefaultRevocationTTL
	}
	return s.rdb.Set(ctx, userRevokedStoreKey(tenantID, userID), "1", ttl).Err()
}

func (s *RedisRevocationStore) IsRevoked(ctx context.Context, claims TokenClaims) (bool, error) {
	if s == nil || s.rdb == nil {
		return false, ErrRevocationUnavailable
	}
	// 一次 MGET 取代三次串行 EXISTS：门禁在签发/刷新/回取时会被多次调用，
	// 每次少两次 Redis 往返，高频 /token 路径的放大尤其明显。
	keys := make([]string, 0, 3)
	if claims.JTI != "" {
		keys = append(keys, jtiRevokedKey+claims.JTI)
	}
	if claims.TenantID != "" && claims.SessionID != "" {
		keys = append(keys, sidRevokedKey(claims.TenantID, claims.SessionID))
	}
	if claims.TenantID != "" && claims.FamilyID != "" {
		keys = append(keys, familyRevokedKey(claims.TenantID, claims.FamilyID))
	}
	if len(keys) == 0 {
		return false, nil
	}
	values, err := s.rdb.MGet(ctx, keys...).Result()
	if err != nil {
		return false, err
	}
	for _, value := range values {
		if value != nil {
			return true, nil
		}
	}
	return false, nil
}

// MemoryRevocationStore 进程内实现，供单测与本地开发使用。
type MemoryRevocationStore struct {
	mu      sync.RWMutex
	revoked map[string]time.Time
}

func NewMemoryRevocationStore() *MemoryRevocationStore {
	return &MemoryRevocationStore{revoked: map[string]time.Time{}}
}

var _ RevocationStore = (*MemoryRevocationStore)(nil)

func (s *MemoryRevocationStore) mark(key string, ttl time.Duration) error {
	if s == nil || key == "" {
		return ErrRevocationUnavailable
	}
	if ttl <= 0 {
		ttl = DefaultRevocationTTL
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked[key] = time.Now().Add(ttl)
	return nil
}

func (s *MemoryRevocationStore) RevokeJTI(_ context.Context, jti string, ttl time.Duration) error {
	return s.mark(jtiRevokedKey+jti, ttl)
}

func (s *MemoryRevocationStore) RevokeSession(_ context.Context, tenantID, sessionID string, ttl time.Duration) error {
	if tenantID == "" || sessionID == "" {
		return ErrRevocationUnavailable
	}
	return s.mark(sidRevokedKey(tenantID, sessionID), ttl)
}

func (s *MemoryRevocationStore) RevokeFamily(_ context.Context, tenantID, familyID string, ttl time.Duration) error {
	if tenantID == "" || familyID == "" {
		return ErrRevocationUnavailable
	}
	return s.mark(familyRevokedKey(tenantID, familyID), ttl)
}

func (s *MemoryRevocationStore) RevokeUser(_ context.Context, tenantID, userID string, ttl time.Duration) error {
	if tenantID == "" || userID == "" {
		return ErrRevocationUnavailable
	}
	return s.mark(userRevokedStoreKey(tenantID, userID), ttl)
}

func (s *MemoryRevocationStore) IsRevoked(_ context.Context, claims TokenClaims) (bool, error) {
	if s == nil {
		return false, ErrRevocationUnavailable
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now()
	keys := []string{}
	if claims.JTI != "" {
		keys = append(keys, jtiRevokedKey+claims.JTI)
	}
	if claims.TenantID != "" && claims.SessionID != "" {
		keys = append(keys, sidRevokedKey(claims.TenantID, claims.SessionID))
	}
	if claims.TenantID != "" && claims.FamilyID != "" {
		keys = append(keys, familyRevokedKey(claims.TenantID, claims.FamilyID))
	}
	for _, key := range keys {
		if exp, ok := s.revoked[key]; ok && now.Before(exp) {
			return true, nil
		}
	}
	return false, nil
}

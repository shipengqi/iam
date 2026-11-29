package mfa

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/redis/go-redis/v9"
)

// RecoveryCodeTTL 是恢复码的一次性凭据保留期。90 天后旧代际 key 自然清理。
const RecoveryCodeTTL = 90 * 24 * time.Hour

func secretKey(tenantID, userID string) string {
	return fmt.Sprintf("iam:mfa:%s:%s", tenantID, userID)
}

// recoveryKey 采用「每码一 key + 代际」布局。gen 取当前 secret 的摘要：
// 重新绑定会换 secret，旧代际 key 立即不可达并由 90 天 TTL 自然清理。
func recoveryKey(tenantID, userID, gen, codeDigest string) string {
	return fmt.Sprintf("iam:mfa:%s:%s:rc:%s:%s", tenantID, userID, gen, codeDigest)
}

// RedisSecretStore 保存 TOTP 密钥（普通 KV）与恢复码（每码一个 onetime.Credential）。
// WATCH 乐观锁 ×3 的重试循环已整段删除：冲突耗尽由 onetime 四态显式表达，
// 不再有 `false, nil` 伪装成「码不存在」的 bug。
type RedisSecretStore struct {
	mu      sync.Mutex
	secrets map[string]string // 仅内存模式（rdb==nil）使用
	rdb     *redis.Client
	cred    onetime.Credential
}

// NewSecretStore 是规范构造函数，可注入任意 Credential。
func NewSecretStore(rdb *redis.Client, cred onetime.Credential) *RedisSecretStore {
	return &RedisSecretStore{secrets: map[string]string{}, rdb: rdb, cred: cred}
}

// NewRedisSecretStore 是生产便捷构造。
func NewRedisSecretStore(rdb *redis.Client) *RedisSecretStore {
	return NewSecretStore(rdb, onetime.New(onetime.NewRedisBackend(rdb), onetime.DefaultMaxAttempts))
}

// NewMemorySecretStore 构造基于 MemoryBackend 的测试 store。
func NewMemorySecretStore() *MemorySecretStore {
	return NewSecretStore(nil, onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))
}

func (s *RedisSecretStore) putSecret(ctx context.Context, key, secret string) error {
	if s.rdb != nil {
		return s.rdb.Set(ctx, key, secret, 0).Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.secrets[key] = secret
	return nil
}

func (s *RedisSecretStore) getSecret(ctx context.Context, key string) (string, error) {
	if s.rdb != nil {
		raw, err := s.rdb.Get(ctx, key).Result()
		if errors.Is(err, redis.Nil) {
			return "", nil
		}
		return raw, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.secrets[key], nil
}

func (s *RedisSecretStore) deleteSecret(ctx context.Context, key string) error {
	if s.rdb != nil {
		return s.rdb.Del(ctx, key).Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.secrets, key)
	return nil
}

// Save 写入 TOTP 密钥，并为每个恢复码签发一个 90 天 TTL 的一次性凭据。
func (s *RedisSecretStore) Save(ctx context.Context, tenantID, userID, secret string, recoveryCodes []string) error {
	if s == nil || s.cred == nil {
		return errors.New("mfa: secret store not configured")
	}
	if tenantID == "" || userID == "" || secret == "" {
		return errors.New("mfa: empty tenant/user/secret")
	}
	if err := s.putSecret(ctx, secretKey(tenantID, userID), secret); err != nil {
		return err
	}
	gen := onetime.Digest(secret)
	for _, code := range recoveryCodes {
		if err := s.cred.Issue(ctx, recoveryKey(tenantID, userID, gen, onetime.Digest(code)),
			struct{}{}, RecoveryCodeTTL); err != nil {
			return err
		}
	}
	return nil
}

// Get 只返回 TOTP 密钥：恢复码消费不再需要「先拉全量码再本地比对」。
func (s *RedisSecretStore) Get(ctx context.Context, tenantID, userID string) (string, error) {
	if s == nil {
		return "", errors.New("mfa: secret store not configured")
	}
	return s.getSecret(ctx, secretKey(tenantID, userID))
}

// ConsumeRecoveryCode 原子消费单个恢复码。
// NotFound -> false,nil；Consumed -> true,nil；Conflict/Unavailable -> false,503。
func (s *RedisSecretStore) ConsumeRecoveryCode(ctx context.Context, tenantID, userID, code string) (bool, error) {
	if s == nil || s.cred == nil {
		return false, response.NewAPIError(response.CodeStateUnavailable, "secret store not configured", nil)
	}
	secret, err := s.Get(ctx, tenantID, userID)
	if err != nil {
		return false, err
	}
	if secret == "" {
		return false, nil // 未绑定，恢复码自然不存在
	}
	gen := onetime.Digest(secret)
	var marker struct{}
	switch r := s.cred.Take(ctx, recoveryKey(tenantID, userID, gen, onetime.Digest(code)), &marker); r.Outcome {
	case onetime.OutcomeConsumed:
		return true, nil
	case onetime.OutcomeNotFound:
		return false, nil
	case onetime.OutcomeConflict, onetime.OutcomeUnavailable:
		reason := ""
		if r.Err != nil {
			reason = r.Err.Error()
		}
		return false, response.NewAPIError(response.CodeStateUnavailable,
			"recovery code store temporarily unavailable",
			map[string]any{"outcome": r.Outcome.String(), "reason": reason})
	default:
		return false, response.NewAPIError(response.CodeStateUnavailable, "unknown credential outcome", nil)
	}
}

// Delete 解绑时清除密钥；旧恢复码 key 因 gen 失配不可达，由 TTL 清理。
// 未配置存储（nil）不返回 nil——静默成功会让解绑看起来生效而密钥实际留存。
func (s *RedisSecretStore) Delete(ctx context.Context, tenantID, userID string) error {
	if s == nil {
		return errors.New("mfa: secret store not configured")
	}
	return s.deleteSecret(ctx, secretKey(tenantID, userID))
}

// MemorySecretStore 是测试用进程内实现。
type MemorySecretStore = RedisSecretStore

var _ SecretStore = (*RedisSecretStore)(nil)

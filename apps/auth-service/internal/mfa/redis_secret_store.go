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

// recoveryPolicy 声明本 adapter 的领域策略：恢复码不存在是良性结果（false,nil，
// 由 Manager 统一折叠为 ErrInvalidCode），存储故障只能是 503。
// 四态到语义的对应由 onetime 唯一决定——本文件不再有第二个 switch。
var recoveryPolicy = onetime.Policy{
	Message: "recovery code store temporarily unavailable",
}

// RedisSecretStore 保存 TOTP 密钥（普通 KV）与恢复码（每码一个 onetime.Credential）。
// WATCH 乐观锁 ×3 的重试循环已整段删除：冲突耗尽由 onetime 四态显式表达，
// 不再有 `false, nil` 伪装成「码不存在」的 bug。
type RedisSecretStore struct {
	mu        sync.Mutex
	secrets   map[string]string // 仅内存模式（rdb==nil）使用
	confirmed map[string]bool
	steps     map[string]int64
	rcGen     map[string]string
	rcCount   map[string]int
	rdb       *redis.Client
	cred      onetime.Credential
}

// NewSecretStore 是规范构造函数，可注入任意 Credential。
func NewSecretStore(rdb *redis.Client, cred onetime.Credential) *RedisSecretStore {
	return &RedisSecretStore{
		secrets: map[string]string{}, confirmed: map[string]bool{}, steps: map[string]int64{},
		rcGen: map[string]string{}, rcCount: map[string]int{},
		rdb: rdb, cred: cred,
	}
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
	delete(s.confirmed, key)
	delete(s.steps, key)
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
	delete(s.confirmed, key)
	delete(s.steps, key)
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
	key := secretKey(tenantID, userID)
	s.mu.Lock()
	if s.rcGen == nil {
		s.rcGen = map[string]string{}
	}
	if s.rcCount == nil {
		s.rcCount = map[string]int{}
	}
	s.rcGen[key] = gen
	s.rcCount[key] = len(recoveryCodes)
	s.mu.Unlock()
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
	key := secretKey(tenantID, userID)
	s.mu.Lock()
	gen := s.rcGen[key]
	s.mu.Unlock()
	if gen == "" {
		gen = onetime.Digest(secret)
	}
	var marker struct{}
	r := s.cred.Take(ctx, recoveryKey(tenantID, userID, gen, onetime.Digest(code)), &marker)
	if err := r.Resolve(recoveryPolicy); err != nil {
		return false, err
	}
	if r.OK() {
		s.mu.Lock()
		if s.rcCount[key] > 0 {
			s.rcCount[key]--
		}
		s.mu.Unlock()
	}
	return r.OK(), nil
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

// VerifyTOTP is only the test adapter. Redis cannot hold authoritative long-lived
// authenticators; production must use GormSecretStore.
func (s *RedisSecretStore) VerifyTOTP(ctx context.Context, tid, uid, code string, confirm bool) (bool, error) {
	if s.rdb != nil {
		return false, response.NewAPIError(response.CodeStateUnavailable, "legacy Redis authenticator store refused", nil)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := secretKey(tid, uid)
	secret := s.secrets[key]
	if secret == "" || (!confirm && !s.confirmed[key]) {
		return false, ErrNotEnrolled
	}
	step, ok := matchingStep(code, secret, time.Now())
	old, used := s.steps[key]
	if !ok || used && step <= old {
		return false, nil
	}
	s.steps[key] = step
	if confirm {
		s.confirmed[key] = true
	}
	return true, nil
}

func (s *RedisSecretStore) Status(_ context.Context, tid, uid string) (Status, error) {
	if s.rdb != nil {
		return Status{}, response.NewAPIError(response.CodeStateUnavailable, "legacy Redis authenticator store refused", nil)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := secretKey(tid, uid)
	if s.secrets[key] == "" {
		return Status{}, nil
	}
	enabled := s.confirmed[key]
	return Status{
		Enabled:                enabled,
		Pending:                !enabled,
		RecoveryCodesRemaining: s.rcCount[key],
	}, nil
}

func (s *RedisSecretStore) ReplaceRecoveryCodes(ctx context.Context, tid, uid string, codes []string) error {
	if s.rdb != nil {
		return response.NewAPIError(response.CodeStateUnavailable, "legacy Redis authenticator store refused", nil)
	}
	s.mu.Lock()
	key := secretKey(tid, uid)
	if s.secrets[key] == "" || !s.confirmed[key] {
		s.mu.Unlock()
		return ErrNotEnrolled
	}
	gen := onetime.Digest(fmt.Sprintf("%s:%d", s.secrets[key], time.Now().UnixNano()))
	if s.rcGen == nil {
		s.rcGen = map[string]string{}
	}
	if s.rcCount == nil {
		s.rcCount = map[string]int{}
	}
	s.rcGen[key] = gen
	s.rcCount[key] = len(codes)
	s.mu.Unlock()
	for _, code := range codes {
		if err := s.cred.Issue(ctx, recoveryKey(tid, uid, gen, onetime.Digest(code)),
			struct{}{}, RecoveryCodeTTL); err != nil {
			return err
		}
	}
	return nil
}

var _ ManagementStore = (*RedisSecretStore)(nil)

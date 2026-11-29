package mfa

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/redis/go-redis/v9"
)

func redisKey(tenantID, userID string) string {
	return fmt.Sprintf("iam:mfa:%s:%s", tenantID, userID)
}

// RedisSecretStore 用 Redis 跨实例共享 TOTP 密钥与恢复码。
// 恢复码消费用 WATCH 乐观锁，避免并发下同一个码被使用两次。
type RedisSecretStore struct {
	rdb *redis.Client
}

func NewRedisSecretStore(rdb *redis.Client) *RedisSecretStore {
	return &RedisSecretStore{rdb: rdb}
}

type storedSecret struct {
	Secret        string   `json:"secret"`
	RecoveryCodes []string `json:"recovery_codes"`
}

func (s *RedisSecretStore) Save(ctx context.Context, tenantID, userID, secret string, recoveryCodes []string) error {
	if s == nil || s.rdb == nil {
		return errors.New("mfa: redis store not configured")
	}
	data, err := json.Marshal(storedSecret{Secret: secret, RecoveryCodes: recoveryCodes})
	if err != nil {
		return err
	}
	// 不设 TTL：MFA 绑定是长期凭据，解绑时由管理端显式删除。
	return s.rdb.Set(ctx, redisKey(tenantID, userID), data, 0).Err()
}

func (s *RedisSecretStore) Get(ctx context.Context, tenantID, userID string) (string, []string, error) {
	if s == nil || s.rdb == nil {
		return "", nil, errors.New("mfa: redis store not configured")
	}
	raw, err := s.rdb.Get(ctx, redisKey(tenantID, userID)).Bytes()
	if errors.Is(err, redis.Nil) {
		return "", nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	var stored storedSecret
	if err := json.Unmarshal(raw, &stored); err != nil {
		return "", nil, err
	}
	return stored.Secret, stored.RecoveryCodes, nil
}

// ConsumeRecoveryCode 原子地移除一个恢复码；未找到返回 false。
func (s *RedisSecretStore) ConsumeRecoveryCode(ctx context.Context, tenantID, userID, code string) (bool, error) {
	if s == nil || s.rdb == nil {
		return false, errors.New("mfa: redis store not configured")
	}
	key := redisKey(tenantID, userID)
	for attempt := 0; attempt < 3; attempt++ {
		txErr := s.rdb.Watch(ctx, func(tx *redis.Tx) error {
			raw, err := tx.Get(ctx, key).Bytes()
			if errors.Is(err, redis.Nil) {
				return errNotFound
			}
			if err != nil {
				return err
			}
			var stored storedSecret
			if err := json.Unmarshal(raw, &stored); err != nil {
				return err
			}
			idx := -1
			for i, rc := range stored.RecoveryCodes {
				if constantTimeEqual(rc, code) {
					idx = i
					break
				}
			}
			if idx < 0 {
				return errCodeNotFound
			}
			stored.RecoveryCodes = append(stored.RecoveryCodes[:idx], stored.RecoveryCodes[idx+1:]...)
			next, err := json.Marshal(stored)
			if err != nil {
				return err
			}
			_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
				pipe.Set(ctx, key, next, 0)
				return nil
			})
			return err
		}, key)
		if errors.Is(txErr, errCodeNotFound) || errors.Is(txErr, errNotFound) {
			return false, nil
		}
		if errors.Is(txErr, redis.TxFailedErr) {
			continue // 并发修改，重试
		}
		if txErr != nil {
			return false, txErr
		}
		return true, nil
	}
	return false, nil
}

// Delete 解绑时清除密钥。
func (s *RedisSecretStore) Delete(ctx context.Context, tenantID, userID string) error {
	if s == nil || s.rdb == nil {
		return nil
	}
	return s.rdb.Del(ctx, redisKey(tenantID, userID)).Err()
}

var _ SecretStore = (*RedisSecretStore)(nil)

var (
	errNotFound     = errors.New("mfa: no enrollment")
	errCodeNotFound = errors.New("mfa: recovery code not found")
)

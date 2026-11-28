package webauthn

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/redis/go-redis/v9"
)

// RedisSessionStore 跨实例保存仪式数据；Take 用 GETDEL 保证一次性消费。
type RedisSessionStore struct {
	rdb *redis.Client
}

func NewRedisSessionStore(rdb *redis.Client) *RedisSessionStore {
	return &RedisSessionStore{rdb: rdb}
}

func redisSessionKey(tenantID, ceremony, id string) string {
	return fmt.Sprintf("iam:webauthn:%s:%s:%s", tenantID, ceremony, id)
}

func (s *RedisSessionStore) Save(ctx context.Context, tenantID, ceremony, id string, data webauthn.SessionData, ttl time.Duration) error {
	buf, err := json.Marshal(data)
	if err != nil {
		return err
	}
	return s.rdb.Set(ctx, redisSessionKey(tenantID, ceremony, id), buf, ttl).Err()
}

func (s *RedisSessionStore) Take(ctx context.Context, tenantID, ceremony, id string) (webauthn.SessionData, error) {
	buf, err := s.rdb.GetDel(ctx, redisSessionKey(tenantID, ceremony, id)).Bytes()
	if err == redis.Nil {
		return webauthn.SessionData{}, ErrSessionInvalid
	}
	if err != nil {
		return webauthn.SessionData{}, err
	}
	var data webauthn.SessionData
	if err := json.Unmarshal(buf, &data); err != nil {
		return webauthn.SessionData{}, err
	}
	return data, nil
}

var _ SessionStore = (*RedisSessionStore)(nil)

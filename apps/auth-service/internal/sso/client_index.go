package sso

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/redis/go-redis/v9"
)

// ClientIndex records which RPs actually used a central SSO session. The
// Back-Channel notification only targets those registered clients, never every
// app in the tenant.
type ClientIndex interface {
	BindClient(ctx context.Context, tenantID, sessionID, clientID string) error
	ClientsForSession(ctx context.Context, tenantID, sessionID string) ([]string, error)
}

func sessionClientsKey(tenantID, sessionID string) string {
	return fmt.Sprintf("iam:sso-clients:%s:%s", tenantID, onetime.Digest(sessionID))
}

// RedisClientIndex keys off the session ID, not the user or client, so two
// independent logins never merge their RP sets.
type RedisClientIndex struct {
	rdb *redis.Client
	ttl time.Duration
}

func NewRedisClientIndex(rdb *redis.Client) *RedisClientIndex {
	return &RedisClientIndex{rdb: rdb, ttl: 8 * 24 * time.Hour}
}

func (s *RedisClientIndex) BindClient(ctx context.Context, tenantID, sessionID, clientID string) error {
	if tenantID == "" || sessionID == "" || clientID == "" {
		return nil
	}
	key := sessionClientsKey(tenantID, sessionID)
	pipe := s.rdb.TxPipeline()
	pipe.SAdd(ctx, key, clientID)
	pipe.Expire(ctx, key, s.ttl)
	_, err := pipe.Exec(ctx)
	return err
}

func (s *RedisClientIndex) ClientsForSession(ctx context.Context, tenantID, sessionID string) ([]string, error) {
	if tenantID == "" || sessionID == "" {
		return nil, nil
	}
	return s.rdb.SMembers(ctx, sessionClientsKey(tenantID, sessionID)).Result()
}

// MemoryClientIndex is the in-process implementation for handler unit tests.
type MemoryClientIndex struct {
	mu      sync.Mutex
	clients map[string]map[string]bool
}

func NewMemoryClientIndex() *MemoryClientIndex {
	return &MemoryClientIndex{clients: map[string]map[string]bool{}}
}

func (s *MemoryClientIndex) BindClient(_ context.Context, tenantID, sessionID, clientID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := sessionClientsKey(tenantID, sessionID)
	if s.clients[key] == nil {
		s.clients[key] = map[string]bool{}
	}
	s.clients[key][clientID] = true
	return nil
}

func (s *MemoryClientIndex) ClientsForSession(_ context.Context, tenantID, sessionID string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for clientID := range s.clients[sessionClientsKey(tenantID, sessionID)] {
		out = append(out, clientID)
	}
	return out, nil
}

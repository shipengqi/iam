// Package passwordhistory 是「最近 N 次密码不可重用」的唯一规则实现。
//
// 它只保存旧密码的哈希指纹（不存明文），校验时连同当前 users.password_hash
// 一起比对。存储是显式 seam：生产用 GormStore 与账号写入同事务，测试用
// MemoryStore。history_count=0 是显式关闭，不是读取失败后的静默降级。
package passwordhistory

import (
	"context"
	"strings"
	"sync"

	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// Store 是历史哈希的持久化 seam。
type Store interface {
	List(ctx context.Context, tenantID, userID string, limit int) ([]string, error)
	Append(ctx context.Context, tenantID, userID, hash, algorithm string, keep int) error
}

// Service 拥有密码历史规则：校验旧密码、归档上一版哈希、裁剪过期记录。
type Service struct {
	store  Store
	hasher *passwordhash.Hasher
}

// New 用默认 Hasher 构造。store 为 nil 属装配错误。
func New(store Store) *Service {
	if store == nil {
		panic("passwordhistory: store is required")
	}
	return NewWithHasher(store, passwordhash.Default())
}

// NewWithHasher 允许显式注入 Hasher（测试算法切换时使用）。
func NewWithHasher(store Store, hasher *passwordhash.Hasher) *Service {
	if store == nil || hasher == nil {
		panic("passwordhistory: store and hasher are required")
	}
	return &Service{store: store, hasher: hasher}
}

// RejectReuse 拒绝与当前密码或最近 count 个历史密码相同的新密码。
func (s *Service) RejectReuse(ctx context.Context, tenantID, userID, currentHash, password string, count int) error {
	if count <= 0 {
		return nil
	}
	hashes, err := s.store.List(ctx, tenantID, userID, count)
	if err != nil {
		return err
	}
	hashes = append([]string{currentHash}, hashes...)
	for _, hash := range hashes {
		if hash == "" {
			continue
		}
		if s.hasher.Verify(hash, password) {
			return response.NewAPIError(response.CodeValidation, "password was used recently", nil)
		}
	}
	return nil
}

// Record 归档本次改密前的哈希。调用方必须与账号写入放在同一事务。
func (s *Service) Record(ctx context.Context, tenantID, userID, previousHash string, count int) error {
	if count <= 0 || previousHash == "" {
		return nil
	}
	return s.store.Append(ctx, tenantID, userID, previousHash, AlgorithmOf(previousHash), count)
}

// AlgorithmOf 从哈希前缀推导算法标识，供审计与后续按算法校验。
func AlgorithmOf(hash string) string {
	if strings.HasPrefix(hash, passwordhash.Argon2Prefix) {
		return passwordhash.AlgorithmArgon2id
	}
	if strings.HasPrefix(hash, passwordhash.Prefix) {
		return "sha256-bcrypt"
	}
	return "legacy-bcrypt"
}

// MemoryStore 是本地/测试 seam，不持久化；生产必须注入 GormStore。
type MemoryStore struct {
	mu      sync.Mutex
	entries map[string][]string
}

func NewMemoryStore() *MemoryStore { return &MemoryStore{entries: map[string][]string{}} }

func (m *MemoryStore) key(tenantID, userID string) string { return tenantID + "\x00" + userID }

func (m *MemoryStore) List(_ context.Context, tenantID, userID string, limit int) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	all := m.entries[m.key(tenantID, userID)]
	if limit > len(all) {
		limit = len(all)
	}
	return append([]string(nil), all[:limit]...), nil
}

func (m *MemoryStore) Append(_ context.Context, tenantID, userID, hash, _ string, keep int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := m.key(tenantID, userID)
	all := append([]string{hash}, m.entries[key]...)
	if keep > 0 && len(all) > keep {
		all = all[:keep]
	}
	m.entries[key] = all
	return nil
}

var _ Store = (*MemoryStore)(nil)

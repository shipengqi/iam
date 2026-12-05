// Package terms 拥有条款/隐私版本化同意的唯一规则：哪些版本当前生效、
// 用户还缺哪些同意、接受时如何幂等留痕。存储是显式 seam，生产用 GormStore，
// 本地/测试用 MemoryStore。读取策略失败一律上抛，不能当作「无生效条款」。
package terms

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// ContentHash 是已发布条款内容的完整性指纹；发布方写库时必须用它。
func ContentHash(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// Store 是条款版本与接受记录的持久化 seam。
type Store interface {
	Active(ctx context.Context, tenantID string, now time.Time) ([]domain.TermsVersion, error)
	Accepted(ctx context.Context, tenantID, userID string) ([]string, error)
	Accept(ctx context.Context, tenantID, userID string, versionIDs []string, ip, ua string, now time.Time) error
}

// Service 拥有强制同意的规则，不决定条款内容或发布时间。
type Service struct {
	store Store
	now   func() time.Time
}

func New(store Store) *Service {
	if store == nil {
		panic("terms: store is required")
	}
	return &Service{store: store, now: time.Now}
}

func NewWithClock(store Store, now func() time.Time) *Service {
	s := New(store)
	if now != nil {
		s.now = now
	}
	return s
}

// ActiveVersions 返回当前生效版本，按 kind + version 稳定排序。
func (s *Service) ActiveVersions(ctx context.Context, tenantID string) ([]domain.TermsVersion, error) {
	versions, err := s.store.Active(ctx, tenantID, s.now())
	if err != nil {
		return nil, err
	}
	sort.Slice(versions, func(i, j int) bool {
		if versions[i].Kind != versions[j].Kind {
			return versions[i].Kind < versions[j].Kind
		}
		return versions[i].Version < versions[j].Version
	})
	return versions, nil
}

// RequireAccepted 拒绝尚未同意全部生效版本的用户。
func (s *Service) RequireAccepted(ctx context.Context, tenantID, userID string) error {
	versions, err := s.ActiveVersions(ctx, tenantID)
	if err != nil {
		return err
	}
	if len(versions) == 0 {
		return nil
	}
	accepted, err := s.store.Accepted(ctx, tenantID, userID)
	if err != nil {
		return err
	}
	set := make(map[string]struct{}, len(accepted))
	for _, id := range accepted {
		set[id] = struct{}{}
	}
	missing := make([]string, 0)
	for _, v := range versions {
		if _, ok := set[v.ID]; !ok {
			missing = append(missing, v.ID)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return response.NewAPIError(response.CodeForbidden, "terms acceptance required",
		map[string]any{"missing_version_ids": missing})
}

// ValidateVersions 检查一批版本 ID 是否全部当前生效，返回去重并排序后的 ID。
// 注册流程在写用户之前调用它，避免无效同意导致半成品账号。
func (s *Service) ValidateVersions(ctx context.Context, tenantID string, versionIDs []string) ([]string, error) {
	if len(versionIDs) == 0 {
		return nil, nil
	}
	versions, err := s.ActiveVersions(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	active := make(map[string]struct{}, len(versions))
	for _, v := range versions {
		active[v.ID] = struct{}{}
	}
	seen := make(map[string]struct{}, len(versionIDs))
	for _, id := range versionIDs {
		if _, ok := active[id]; !ok {
			return nil, response.NewAPIError(response.CodeValidation, "unknown or inactive terms version", nil)
		}
		seen[id] = struct{}{}
	}
	ordered := make([]string, 0, len(seen))
	for id := range seen {
		ordered = append(ordered, id)
	}
	sort.Strings(ordered)
	return ordered, nil
}

// ValidateAll 要求一批 ID 覆盖全部生效版本，供注册入口强制首次同意。
func (s *Service) ValidateAll(ctx context.Context, tenantID string, versionIDs []string) error {
	versions, err := s.ActiveVersions(ctx, tenantID)
	if err != nil {
		return err
	}
	given := make(map[string]struct{}, len(versionIDs))
	for _, id := range versionIDs {
		given[id] = struct{}{}
	}
	missing := make([]string, 0)
	for _, v := range versions {
		if _, ok := given[v.ID]; !ok {
			missing = append(missing, v.ID)
		}
	}
	if len(missing) > 0 {
		return response.NewAPIError(response.CodeValidation, "terms acceptance required",
			map[string]any{"missing_version_ids": missing})
	}
	return nil
}

// Accept 幂等记录对指定版本的同意。版本必须是当前生效版本；
// 接受已过期的版本没有意义，接受未知版本可能是构造请求攻击。
func (s *Service) Accept(ctx context.Context, tenantID, userID string, versionIDs []string, ip, ua string) error {
	ordered, err := s.ValidateVersions(ctx, tenantID, versionIDs)
	if err != nil || len(ordered) == 0 {
		return err
	}
	return s.store.Accept(ctx, tenantID, userID, ordered, ip, ua, s.now())
}

// ValidateContent 校验发布内容与其声明的哈希是否一致。
func ValidateContent(version domain.TermsVersion) error {
	if version.ContentHash != ContentHash(version.Content) {
		return fmt.Errorf("terms: content hash mismatch for %s", version.ID)
	}
	return nil
}

// MemoryStore 是本地/测试 seam，不持久化。
type MemoryStore struct {
	mu        sync.Mutex
	versions  map[string][]domain.TermsVersion
	accepted  map[string][]string
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		versions: map[string][]domain.TermsVersion{},
		accepted: map[string][]string{},
	}
}

func (m *MemoryStore) AddVersions(tenantID string, versions ...domain.TermsVersion) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, v := range versions {
		v.TenantID = tenantID
		m.versions[tenantID] = append(m.versions[tenantID], v)
	}
}

func (m *MemoryStore) Active(_ context.Context, tenantID string, now time.Time) ([]domain.TermsVersion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []domain.TermsVersion{}
	for _, v := range m.versions[tenantID] {
		if !v.EffectiveAt.After(now) {
			out = append(out, v)
		}
	}
	return out, nil
}

func (m *MemoryStore) Accepted(_ context.Context, tenantID, userID string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.accepted[tenantID+"\x00"+userID]...), nil
}

func (m *MemoryStore) Accept(_ context.Context, tenantID, userID string, versionIDs []string, _, _ string, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := tenantID + "\x00" + userID
	set := map[string]struct{}{}
	for _, id := range m.accepted[key] {
		set[id] = struct{}{}
	}
	for _, id := range versionIDs {
		if _, ok := set[id]; !ok {
			m.accepted[key] = append(m.accepted[key], id)
			set[id] = struct{}{}
		}
	}
	return nil
}

var _ Store = (*MemoryStore)(nil)

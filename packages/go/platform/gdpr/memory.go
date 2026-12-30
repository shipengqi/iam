package gdpr

import (
	"context"
	"sync"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
)

// MemoryStore 是本地/测试 seam，不持久化；生产必须注入 GormStore。
type MemoryStore struct {
	mu       sync.Mutex
	exports  map[string]ExportData
	requests []domain.DeletionRequest
	audits   []AuditFact
	purged   []string
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{exports: map[string]ExportData{}}
}

func (m *MemoryStore) SetExport(tenantID, userID string, data ExportData) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.exports[tenantID+"\x00"+userID] = data
}

func (m *MemoryStore) Export(_ context.Context, tenantID, userID string) (ExportData, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.exports[tenantID+"\x00"+userID], nil
}

func (m *MemoryStore) RequestDeletion(_ context.Context, request domain.DeletionRequest, audit AuditFact) (time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.requests {
		if existing.TenantID == request.TenantID && existing.UserID == request.UserID && existing.Status == "pending" {
			return existing.RetainUntil, nil
		}
	}
	m.requests = append(m.requests, request)
	m.audits = append(m.audits, audit)
	return request.RetainUntil, nil
}

// Audits 返回测试中记录的同事务审计事实快照。
func (m *MemoryStore) Audits() []AuditFact {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]AuditFact(nil), m.audits...)
}

func (m *MemoryStore) Due(_ context.Context, now time.Time, limit int) ([]domain.DeletionRequest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []domain.DeletionRequest{}
	for _, request := range m.requests {
		if request.Status == "pending" && !request.RetainUntil.After(now) {
			out = append(out, request)
			if len(out) == limit {
				break
			}
		}
	}
	return out, nil
}

func (m *MemoryStore) Purge(_ context.Context, request domain.DeletionRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.requests {
		if m.requests[i].ID == request.ID {
			if m.requests[i].Status != "pending" {
				return ErrAlreadyPurged
			}
			completed := time.Now().UTC()
			m.requests[i].Status = "purged"
			m.requests[i].CompletedAt = &completed
			m.purged = append(m.purged, request.TenantID+"\x00"+request.UserID)
			return nil
		}
	}
	return ErrAlreadyPurged
}

var _ Store = (*MemoryStore)(nil)

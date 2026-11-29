package tenantadmission

import (
	"context"
	"net/http"
	"sync"

	"github.com/iam-platform/iam/packages/go/domain"
)

// StubAdmission 是 TenantAdmission 的测试 adapter（外部 seam 的第二实现）。
// 可编程注入已准入上下文或拒绝错误，并记录调用次数与最近一次 tenantID。
type StubAdmission struct {
	mu           sync.Mutex
	Admitted     *Admission
	Err          error
	Calls        int
	LastTenantID string
}

// NewStubAdmission 构造一个默认放行（默认配置）的桩。
func NewStubAdmission() *StubAdmission {
	return &StubAdmission{}
}

// SetAdmitted 设置成功路径返回的已准入上下文。
func (s *StubAdmission) SetAdmitted(adm *Admission) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Admitted = adm
}

// SetErr 设置拒绝错误；非 nil 时 Admit 恒返回该错误。
func (s *StubAdmission) SetErr(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Err = err
}

// CallCount 返回 Admit 被调用的次数（并发安全）。
func (s *StubAdmission) CallCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Calls
}

// Admit 返回编程好的结果，并累加调用计数。
func (s *StubAdmission) Admit(_ context.Context, tenantID string) (*Admission, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Calls++
	s.LastTenantID = tenantID
	if s.Err != nil {
		return nil, s.Err
	}
	if s.Admitted != nil {
		return s.Admitted, nil
	}
	return NewAdmission(domain.DefaultTenantConfig(), "", 0), nil
}

// Invalidate 是桩的空实现。
func (s *StubAdmission) Invalidate(string) {}

var _ TenantAdmission = (*StubAdmission)(nil)

// LegacyConfigReader 是旧 ConfigReader 的最小形状（duck typing）。
// tenantadmission 不 import usecase，因此不会产生循环依赖。
type LegacyConfigReader interface {
	GetConfig(ctx context.Context, tenantID string) (domain.TenantConfig, error)
}

type legacyAdmission struct {
	reader LegacyConfigReader
}

// AdaptLegacy 把旧 ConfigReader 包装成 TenantAdmission，仅供未迁移的旧测试使用。
// 生产装配必须注入真实 Service；该适配层不提供地域判定，也不提供 TTL。
// 旧 reader 的错误一律 fail-closed 转为 503；已是地域拒绝的错误原样保留。
func AdaptLegacy(reader LegacyConfigReader) TenantAdmission {
	if reader == nil {
		return nil
	}
	return &legacyAdmission{reader: reader}
}

func (a *legacyAdmission) Admit(ctx context.Context, tenantID string) (*Admission, error) {
	cfg, err := a.reader.GetConfig(ctx, tenantID)
	if err != nil {
		if IsRegionDenied(err) {
			return nil, err
		}
		return nil, newDenial(ErrStateUnavailable, CodeStateUnavailable, "tenant state unavailable", http.StatusServiceUnavailable)
	}
	return NewAdmission(cfg, "", 0), nil
}

func (a *legacyAdmission) Invalidate(string) {}

var _ TenantAdmission = (*legacyAdmission)(nil)

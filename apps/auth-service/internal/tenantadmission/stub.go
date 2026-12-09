package tenantadmission

import (
	"context"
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
	cfg := domain.DefaultTenantConfig()
	// 测试基线不含人机校验：需要验证码的用例显式 SetAdmitted 注入配置。
	cfg.Auth.CaptchaImageEnabled = false
	cfg.Auth.CaptchaBehaviorEnabled = false
	return NewAdmission(cfg, "", 0), nil
}

// Invalidate 是桩的空实现。
func (s *StubAdmission) Invalidate(string) {}

var _ TenantAdmission = (*StubAdmission)(nil)

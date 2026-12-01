package credentialrevocation

import (
	"context"
	"sync"
	"time"
)

// DegradedEvent 是一次非关键步骤失败的内部记录。
type DegradedEvent struct {
	Scope Scope
	Step  string
	Err   error
}

// MemorySink 是可编程注入失败、并记录调用顺序的测试 adapter。
type MemorySink struct {
	mu       sync.Mutex
	calls    []string
	failures map[string]error
}

// NewMemorySink 构造无失败的测试 sink。
func NewMemorySink() *MemorySink {
	return &MemorySink{calls: make([]string, 0, 4), failures: map[string]error{}}
}

// SetFail 注入某一步的真实失败（step ∈ Step* 常量）。
func (s *MemorySink) SetFail(step string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failures == nil {
		s.failures = map[string]error{}
	}
	s.failures[step] = err
}

// Steps 返回已执行步骤的快照（按执行顺序）。
func (s *MemorySink) Steps() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.calls))
	copy(out, s.calls)
	return out
}

func (s *MemorySink) record(step string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, step)
	return s.failures[step]
}

// BumpCredentialVersion 记录权威代际递增步骤。
func (s *MemorySink) BumpCredentialVersion(_ context.Context, _ Scope) error {
	return s.record(StepBumpCredentialVersion)
}

// RevokeUser 记录关键步骤并按注入返回结果。
func (s *MemorySink) RevokeUser(_ context.Context, _ Scope, _ time.Duration) error {
	return s.record(StepRevokeUser)
}

// DeleteUserSessions 记录非关键步骤并按注入返回结果。
func (s *MemorySink) DeleteUserSessions(_ context.Context, _ Scope) error {
	return s.record(StepDeleteSessions)
}

// RevokeSession 记录非关键步骤并按注入返回结果。
func (s *MemorySink) RevokeSession(_ context.Context, _ Scope, _ time.Duration) error {
	return s.record(StepRevokeSession)
}

// DeleteSession 记录精确会话删除步骤。
func (s *MemorySink) DeleteSession(_ context.Context, _ Scope) error {
	return s.record(StepDeleteSession)
}

// RevokeFamily 记录 refresh family 作废步骤。
func (s *MemorySink) RevokeFamily(_ context.Context, _ Scope, _ time.Duration) error {
	return s.record(StepRevokeFamily)
}

// RevokeJTI 记录步骤并按注入返回结果。
func (s *MemorySink) RevokeJTI(_ context.Context, _ Scope, _ time.Duration) error {
	return s.record(StepRevokeJTI)
}

// MemoryReporter 断言非关键失败确实在 module 内部被聚合。
type MemoryReporter struct {
	mu     sync.Mutex
	Events []DegradedEvent
}

// NewMemoryReporter 构造空的事件记录器。
func NewMemoryReporter() *MemoryReporter { return &MemoryReporter{} }

// Degraded 记录一次降级事件。
func (r *MemoryReporter) Degraded(_ context.Context, s Scope, step string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Events = append(r.Events, DegradedEvent{Scope: s, Step: step, Err: err})
}

// Snapshot 返回降级事件的快照。
func (r *MemoryReporter) Snapshot() []DegradedEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]DegradedEvent, len(r.Events))
	copy(out, r.Events)
	return out
}

var (
	_ Sink     = (*MemorySink)(nil)
	_ Reporter = (*MemoryReporter)(nil)
)

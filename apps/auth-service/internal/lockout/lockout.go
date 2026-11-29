// Package lockout 实现登录失败计数与锁定策略。
package lockout

import (
	"context"
	"sync"
	"time"
)

// Policy 锁定策略（租户可配）。
type Policy struct {
	MaxFailures   int           `json:"max_failures"`   // 失败次数阈值，默认 5
	LockDuration  time.Duration `json:"lock_duration"`  // 锁定基准时长，默认 15 分钟
	BackoffFactor int           `json:"backoff_factor"` // 递增倍数（第 n 次锁定 = base * factor^(n-1)）
	MaxLock       time.Duration `json:"max_lock"`       // 锁定上限，默认 24 小时
}

func DefaultPolicy() Policy {
	return Policy{
		MaxFailures: 5, LockDuration: 15 * time.Minute,
		BackoffFactor: 2, MaxLock: 24 * time.Hour,
	}
}

// Status 描述账号当前锁定状态。
type Status struct {
	Locked      bool
	LockedUntil *time.Time
	Failures    int
}

// Store 抽象失败计数存储（生产 Redis，测试内存）。
type Store interface {
	Get(ctx context.Context, key string) (Status, error)
	RecordFailure(ctx context.Context, key string, until time.Time) (int, error)
	Clear(ctx context.Context, key string) error
}

// Service 封装锁定判定逻辑。
type Service struct {
	store  Store
	policy Policy
}

func NewService(store Store, policy Policy) *Service {
	if policy.MaxFailures <= 0 {
		policy = DefaultPolicy()
	}
	return &Service{store: store, policy: policy}
}

// Check 检查是否已锁定。
// 锁定期满必须在存储中清零失败计数：只返回 Locked=false 而保留 Failures，
// 会让 captcha_after 阈值永久命中；SSO 端点此前无法提交验证码，直接形成死锁。
// Clear 失败原样上抛（fail-closed），不返回带旧计数的「已解锁」状态。
func (s *Service) Check(ctx context.Context, key string) (Status, error) {
	st, err := s.store.Get(ctx, key)
	if err != nil {
		return Status{}, err
	}
	if st.LockedUntil != nil && time.Now().Before(*st.LockedUntil) {
		st.Locked = true
		return st, nil
	}
	if st.LockedUntil != nil {
		if err := s.store.Clear(ctx, key); err != nil {
			return Status{}, err
		}
		return Status{}, nil
	}
	st.Locked = false
	return st, nil
}

// RecordFailure 记录一次失败，返回累计失败次数与锁定到期时间。
// 达到阈值后按递增倍数计算锁定时长。
func (s *Service) RecordFailure(ctx context.Context, key string, overrides ...Policy) (failures int, lockedUntil *time.Time, err error) {
	policy := s.policy
	if len(overrides) > 0 && overrides[0].MaxFailures > 0 {
		policy = overrides[0]
	}
	st, err := s.store.Get(ctx, key)
	if err != nil {
		return 0, nil, err
	}
	// 锁定已过期则重新计数；必须同时清掉存储中的旧计数，
	// 否则返回的 failures 与存储实际值分叉（下一次 Check 又会读到旧值）。
	if st.LockedUntil != nil && !time.Now().Before(*st.LockedUntil) {
		if err := s.store.Clear(ctx, key); err != nil {
			return 0, nil, err
		}
		st.Failures = 0
	}
	failures = st.Failures + 1
	if failures >= policy.MaxFailures {
		round := (failures-policy.MaxFailures)/policy.MaxFailures + 1
		duration := policy.LockDuration
		for i := 1; i < round && policy.BackoffFactor > 1; i++ {
			duration *= time.Duration(policy.BackoffFactor)
			if duration > policy.MaxLock {
				duration = policy.MaxLock
				break
			}
		}
		if duration > policy.MaxLock {
			duration = policy.MaxLock
		}
		until := time.Now().Add(duration)
		lockedUntil = &until
	}
	_, err = s.store.RecordFailure(ctx, key, untilOrZero(lockedUntil))
	return failures, lockedUntil, err
}

func untilOrZero(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}

func (s *Service) Clear(ctx context.Context, key string) error {
	return s.store.Clear(ctx, key)
}

// MemoryStore 进程内实现，仅供测试。
type MemoryStore struct {
	mu     sync.Mutex
	values map[string]Status
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{values: map[string]Status{}}
}

func (s *MemoryStore) Get(ctx context.Context, key string) (Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.values[key], nil
}

func (s *MemoryStore) RecordFailure(ctx context.Context, key string, until time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.values[key]
	st.Failures++
	if !until.IsZero() {
		u := until
		st.LockedUntil = &u
	}
	s.values[key] = st
	return st.Failures, nil
}

func (s *MemoryStore) Clear(ctx context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.values, key)
	return nil
}

var _ Store = (*MemoryStore)(nil)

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

// AtomicStore 是可选的高阶能力：把「读状态→判定→写回」合成一次原子操作。
// 生产 RedisStore 实现它，消除多实例并发下的读-改-写竞态（Check 的 Clear
// 吞掉并发失败计数、RecordFailure 的旧值回写覆盖成功登录的 Clear）。
// 未实现的存储（测试替身 / MemoryStore）由 Service 走原有的多步路径。
type AtomicStore interface {
	// CheckAndReset 原子读取锁定状态；锁已到期时同时清零，返回空状态。
	CheckAndReset(ctx context.Context, key string, now time.Time) (Status, error)
	// RecordAndLock 原子完成：过期归零 → failures+1 → 达阈值则按 policy 计算
	// 锁定时长并写入，返回新的失败数与锁定到期时间（未锁定为 nil）。
	RecordAndLock(ctx context.Context, key string, policy Policy, now time.Time) (int, *time.Time, error)
}

// lockUntil 计算达到阈值后的锁定到期时间，供非原子路径与原子存储共用。
// backoff 规则：第 n 轮锁定 = LockDuration * BackoffFactor^(n-1)，上限 MaxLock。
func lockUntil(policy Policy, failures int, now time.Time) *time.Time {
	if failures < policy.MaxFailures || policy.MaxFailures <= 0 {
		return nil
	}
	round := (failures-policy.MaxFailures)/policy.MaxFailures + 1
	duration := policy.LockDuration
	for i := 1; i < round && policy.BackoffFactor > 1; i++ {
		duration *= time.Duration(policy.BackoffFactor)
		if duration > policy.MaxLock {
			duration = policy.MaxLock
			break
		}
	}
	if policy.MaxLock > 0 && duration > policy.MaxLock {
		duration = policy.MaxLock
	}
	until := now.Add(duration)
	return &until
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
	now := time.Now()
	// 原子路径（生产 RedisStore）：读状态 + 过期清零在一条 Lua 内完成，不会
	// 吞掉并发 RecordFailure 刚写入的计数。
	if atomic, ok := s.store.(AtomicStore); ok {
		st, err := atomic.CheckAndReset(ctx, key, now)
		if err != nil {
			return Status{}, err
		}
		if st.LockedUntil != nil && now.Before(*st.LockedUntil) {
			st.Locked = true
		}
		return st, nil
	}
	// 非原子路径（MemoryStore / 测试替身）：保留原多步逻辑。
	st, err := s.store.Get(ctx, key)
	if err != nil {
		return Status{}, err
	}
	if st.LockedUntil != nil && now.Before(*st.LockedUntil) {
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
	now := time.Now()
	// 原子路径（生产 RedisStore）：全部状态变更在一条 Lua 内完成，杜绝
	// 「旧读值 + 并发成功登录 Clear → 刚登录却被锁」的矛盾状态。
	if atomic, ok := s.store.(AtomicStore); ok {
		return atomic.RecordAndLock(ctx, key, policy, now)
	}
	// 非原子路径（MemoryStore / 测试替身）。
	st, err := s.store.Get(ctx, key)
	if err != nil {
		return 0, nil, err
	}
	// 锁定已过期则重新计数；必须同时清掉存储中的旧计数，
	// 否则返回的 failures 与存储实际值分叉（下一次 Check 又会读到旧值）。
	if st.LockedUntil != nil && !now.Before(*st.LockedUntil) {
		if err := s.store.Clear(ctx, key); err != nil {
			return 0, nil, err
		}
		st.Failures = 0
	}
	failures = st.Failures + 1
	lockedUntil = lockUntil(policy, failures, now)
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

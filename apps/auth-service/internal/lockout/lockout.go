// Package lockout 实现登录失败计数与锁定策略。
//
// 规则只有一份：Service 拥有退避计算、到期归零与失败计数推进。Backend
// 只提供「读状态 + 权威时间」和「按 token 原子写状态」，不解释策略。
// 生产 Redis 与内存 adapter 跨同一个 seam，测试因此覆盖生产语义。
package lockout

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/response"
)

// Policy 锁定策略（租户可配）。作为 RecordFailure 的必需值传入。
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

// State 是一次原子状态迁移的完整载荷。Token 为空当且仅当状态不存在；
// LockedUntil 为零值表示未锁定；Rounds 记录自上次 Clear 以来连续触发锁定的轮次，
// 锁到期归零 Failures 时仍保留 Rounds，使 BackoffFactor 退避在下一轮真正生效。
type State struct {
	Failures    int
	Rounds      int
	LockedUntil time.Time
	Token       string
}

// Backend 是锁状态的存储 seam。实现只负责原子读写与权威时间，
// 不实现锁定规则；两个 adapter（内存 / Redis）跨同一 seam。
type Backend interface {
	// Load 返回当前状态与后端权威时间（生产为 Redis TIME）。
	Load(ctx context.Context, key string) (State, time.Time, error)
	// LoadMany 一次读回多个 key 的状态，返回与 keys 等长的切片和单一权威时间。
	// 管理面批量读必须走这里：逐 key 调 Load 会退化成 N 次往返。
	LoadMany(ctx context.Context, keys []string) ([]State, time.Time, error)
	// CompareAndSwap 仅在 token 仍匹配时写入 next，false 表示并发冲突需重试。
	// expiresAt 由 Service 按后端权威时间算出，adapter 只负责落盘。
	CompareAndSwap(ctx context.Context, key, expectedToken string, next State, expiresAt time.Time) (bool, error)
	Clear(ctx context.Context, key string) error
}

var (
	// ErrContention 表示连续冲突，状态无法确认，按 503 处理。
	ErrContention    = errors.New("lockout state changed concurrently")
	errInvalidPolicy = errors.New("invalid lockout policy")
)

// DefaultRetention 是状态保留时长的默认值；构造 Service 时传入。
const DefaultRetention = 24 * time.Hour

const maxAttempts = 8

// Service 是锁定规则的唯一 owner：读状态 → 应用规则 → CAS 写回。
// 没有可选能力发现，也没有 nil 降级分支。
type Service struct {
	backend   Backend
	retention time.Duration
}

// NewService 构造规则 module。retention 是状态保留时长，至少覆盖策略上限。
func NewService(backend Backend, retention time.Duration) *Service {
	if backend == nil {
		panic("lockout: missing backend")
	}
	if retention <= 0 {
		retention = DefaultRetention
	}
	return &Service{backend: backend, retention: retention}
}

// validatePolicy 拒绝无法执行的策略，绝不静默回落默认值。
func validatePolicy(policy Policy) error {
	if policy.MaxFailures <= 0 || policy.LockDuration <= 0 ||
		policy.BackoffFactor < 1 || policy.MaxLock <= 0 || policy.MaxLock < policy.LockDuration {
		return errInvalidPolicy
	}
	return nil
}

// lockUntilForRound 是退避规则的唯一实现：第 round 轮锁定 =
// LockDuration * BackoffFactor^(round-1)，封顶 MaxLock。
func lockUntilForRound(policy Policy, round int, now time.Time) *time.Time {
	if round <= 0 {
		return nil
	}
	duration := policy.LockDuration
	for i := 1; i < round && policy.BackoffFactor > 1; i++ {
		if duration > policy.MaxLock/time.Duration(policy.BackoffFactor) {
			duration = policy.MaxLock
			break
		}
		duration *= time.Duration(policy.BackoffFactor)
	}
	if duration > policy.MaxLock {
		duration = policy.MaxLock
	}
	until := now.Add(duration)
	return &until
}

func (s *Service) ttlFor(policy Policy) time.Duration {
	ttl := s.retention
	if policy.MaxLock > ttl {
		ttl = policy.MaxLock
	}
	return ttl + time.Second
}

func unavailable(err error) error {
	if err == nil {
		err = ErrContention
	}
	out := response.NewAPIError(response.CodeStateUnavailable, "lockout state unavailable", nil)
	out.Cause = err
	return out
}

func newToken() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand 不可用意味着无法安全推进状态，调用方按 503 fail-closed。
		return ""
	}
	return hex.EncodeToString(b[:])
}

func statusOf(st State, now time.Time) Status {
	out := Status{Failures: st.Failures}
	if !st.LockedUntil.IsZero() {
		if now.Before(st.LockedUntil) {
			out.Locked = true
			u := st.LockedUntil
			out.LockedUntil = &u
		}
	}
	return out
}

func timeOrZero(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}

// Check 检查是否已锁定。锁到期时原子归零失败计数：只返回 Locked=false
// 而保留 Failures，会让 captcha_after 阈值永久命中（SSO 端点直接死锁）。
// 读写错误一律 503，不返回带旧计数的「已解锁」状态。
func (s *Service) Check(ctx context.Context, key string) (Status, error) {
	for attempt := 0; attempt < maxAttempts; attempt++ {
		st, now, err := s.backend.Load(ctx, key)
		if err != nil {
			return Status{}, unavailable(err)
		}
		if st.LockedUntil.IsZero() || now.Before(st.LockedUntil) {
			return statusOf(st, now), nil
		}
		// 锁到期时归零 Failures（避免 captcha_after 死锁），但保留 Rounds，
		// 让用户在 retention 内再次连续触发锁定时按 BackoffFactor 递增时长。
		next := State{Rounds: st.Rounds, Token: newToken()}
		if next.Token == "" {
			return Status{}, unavailable(errors.New("cannot allocate lockout token"))
		}
		ok, err := s.backend.CompareAndSwap(ctx, key, st.Token, next, now.Add(s.retention))
		if err != nil {
			return Status{}, unavailable(err)
		}
		if ok {
			return Status{}, nil
		}
	}
	return Status{}, unavailable(ErrContention)
}

// CheckMany 批量检查多个 key 的锁定状态，只做一次后端往返。
// 已到期的锁仍复用 Check 的单键原子归零：批量读只负责取状态，
// 归零是写路径，且到期锁相对罕见，不值得为它批量提交 CAS。
func (s *Service) CheckMany(ctx context.Context, keys []string) (map[string]Status, error) {
	out := make(map[string]Status, len(keys))
	if len(keys) == 0 {
		return out, nil
	}
	states, now, err := s.backend.LoadMany(ctx, keys)
	if err != nil {
		return nil, unavailable(err)
	}
	for i, key := range keys {
		if _, done := out[key]; done {
			continue
		}
		st := states[i]
		if st.LockedUntil.IsZero() || now.Before(st.LockedUntil) {
			out[key] = statusOf(st, now)
			continue
		}
		status, err := s.Check(ctx, key)
		if err != nil {
			return nil, err
		}
		out[key] = status
	}
	return out, nil
}

// RecordFailure 按给定策略记一次失败，返回累计失败数与锁定到期时间。
// 达到阈值后按唯一退避规则计算锁定时长；策略是必需参数，不做隐式覆盖。
func (s *Service) RecordFailure(ctx context.Context, key string, policy Policy) (int, *time.Time, error) {
	if err := validatePolicy(policy); err != nil {
		return 0, nil, unavailable(err)
	}
	for attempt := 0; attempt < maxAttempts; attempt++ {
		st, now, err := s.backend.Load(ctx, key)
		if err != nil {
			return 0, nil, unavailable(err)
		}
		failures := st.Failures
		rounds := st.Rounds
		wasLocked := !st.LockedUntil.IsZero() && now.Before(st.LockedUntil)
		if !st.LockedUntil.IsZero() && !now.Before(st.LockedUntil) {
			failures = 0
		}
		failures++
		var until *time.Time
		if failures >= policy.MaxFailures {
			round := rounds
			if !wasLocked {
				round = rounds + 1
			}
			// 兼容直接对已锁定状态连续 RecordFailure 的场景（按失败倍数推进轮次）。
			if byFailures := (failures-policy.MaxFailures)/policy.MaxFailures + 1; byFailures > round {
				round = byFailures
			}
			rounds = round
			until = lockUntilForRound(policy, round, now)
		}
		token := newToken()
		if token == "" {
			return 0, nil, unavailable(errors.New("cannot allocate lockout token"))
		}
		next := State{Failures: failures, Rounds: rounds, LockedUntil: timeOrZero(until), Token: token}
		ok, err := s.backend.CompareAndSwap(ctx, key, st.Token, next, now.Add(s.ttlFor(policy)))
		if err != nil {
			return 0, nil, unavailable(err)
		}
		if ok {
			return failures, until, nil
		}
	}
	return 0, nil, unavailable(ErrContention)
}

// Clear 清除失败计数与锁定状态。错误原样上抛，成功登录不能吞掉清零失败。
func (s *Service) Clear(ctx context.Context, key string) error {
	if err := s.backend.Clear(ctx, key); err != nil {
		return unavailable(err)
	}
	return nil
}

// MemoryBackend 进程内 adapter，仅供测试。
// 时钟可注入，亚秒精度与 Redis TIME 对齐。
type MemoryBackend struct {
	mu     sync.Mutex
	values map[string]memoryEntry
	now    func() time.Time
}

type memoryEntry struct {
	state     State
	expiresAt time.Time
}

func NewMemoryBackend() *MemoryBackend {
	return NewMemoryBackendWithClock(time.Now)
}

func NewMemoryBackendWithClock(now func() time.Time) *MemoryBackend {
	if now == nil {
		now = time.Now
	}
	return &MemoryBackend{values: map[string]memoryEntry{}, now: now}
}

func (b *MemoryBackend) current() time.Time { return b.now().UTC() }

func (b *MemoryBackend) Load(ctx context.Context, key string) (State, time.Time, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.current()
	entry, ok := b.values[key]
	if ok && !now.Before(entry.expiresAt) {
		delete(b.values, key)
		ok = false
	}
	if !ok {
		return State{}, now, nil
	}
	return entry.state, now, nil
}

func (b *MemoryBackend) LoadMany(ctx context.Context, keys []string) ([]State, time.Time, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.current()
	states := make([]State, len(keys))
	for i, key := range keys {
		entry, ok := b.values[key]
		if ok && !now.Before(entry.expiresAt) {
			delete(b.values, key)
			ok = false
		}
		if ok {
			states[i] = entry.state
		}
	}
	return states, now, nil
}

func (b *MemoryBackend) CompareAndSwap(ctx context.Context, key, expectedToken string, next State, expiresAt time.Time) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.current()
	entry, ok := b.values[key]
	if ok && !now.Before(entry.expiresAt) {
		delete(b.values, key)
		ok = false
	}
	currentToken := ""
	if ok {
		currentToken = entry.state.Token
	}
	if currentToken != expectedToken {
		return false, nil
	}
	b.values[key] = memoryEntry{state: next, expiresAt: expiresAt.UTC()}
	return true, nil
}

func (b *MemoryBackend) Clear(ctx context.Context, key string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.values, key)
	return nil
}

var (
	_ Backend = (*MemoryBackend)(nil)
)

package lockout_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func newService(b lockout.Backend) *lockout.Service {
	return lockout.NewService(b, lockout.DefaultRetention)
}

func TestLockAfterThreshold(t *testing.T) {
	svc := newService(lockout.NewMemoryBackend())
	ctx := context.Background()
	key := "u1"

	for i := 1; i < 5; i++ {
		failures, until, err := svc.RecordFailure(ctx, key, lockout.DefaultPolicy())
		if err != nil || failures != i || until != nil {
			t.Fatalf("failure %d: failures=%d until=%v err=%v", i, failures, until, err)
		}
	}
	failures, until, err := svc.RecordFailure(ctx, key, lockout.DefaultPolicy())
	if err != nil || failures != 5 || until == nil {
		t.Fatalf("5th failure should lock: failures=%d until=%v err=%v", failures, until, err)
	}
	st, err := svc.Check(ctx, key)
	if err != nil || !st.Locked {
		t.Fatalf("account should be locked: %+v / %v", st, err)
	}
}

func TestClearUnlocks(t *testing.T) {
	svc := newService(lockout.NewMemoryBackend())
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		_, _, err := svc.RecordFailure(ctx, "u1", lockout.DefaultPolicy())
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.Clear(ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	st, err := svc.Check(ctx, "u1")
	if err != nil || st.Locked || st.Failures != 0 {
		t.Fatalf("after clear: %+v / %v", st, err)
	}
}

func TestExpiredLockResetsCounter(t *testing.T) {
	backend := lockout.NewMemoryBackend()
	svc := newService(backend)
	ctx := context.Background()
	past := time.Now().UTC().Add(-time.Minute)
	seeded := lockout.State{Failures: 7, LockedUntil: past, Token: "seed"}
	if ok, err := backend.CompareAndSwap(ctx, "u1", "", seeded, time.Now().UTC().Add(time.Hour)); err != nil || !ok {
		t.Fatalf("seed expired state: ok=%v err=%v", ok, err)
	}
	failures, _, err := svc.RecordFailure(ctx, "u1", lockout.DefaultPolicy())
	if err != nil || failures != 1 {
		t.Fatalf("expired lock should reset counter: %d / %v", failures, err)
	}
}

// TestCheckClearsExpiredLock 守 P0 死锁的锁过期一半：Check 发现锁到期必须在
// 存储层归零失败计数，否则 captcha_after 阈值会永久命中（SSO 死锁）。
func TestCheckClearsExpiredLock(t *testing.T) {
	backend := lockout.NewMemoryBackend()
	svc := newService(backend)
	ctx := context.Background()
	key := "u-expired"
	for i := 0; i < 5; i++ {
		if _, _, err := svc.RecordFailure(ctx, key, lockout.DefaultPolicy()); err != nil {
			t.Fatal(err)
		}
	}
	st, _, _ := backend.Load(ctx, key)
	st.LockedUntil = time.Now().UTC().Add(-time.Minute)
	if ok, err := backend.CompareAndSwap(ctx, key, st.Token, st, time.Now().UTC().Add(time.Hour)); err != nil || !ok {
		t.Fatalf("expire lock: ok=%v err=%v", ok, err)
	}

	got, err := svc.Check(ctx, key)
	if err != nil || got.Locked || got.Failures != 0 || got.LockedUntil != nil {
		t.Fatalf("expired lock Check = %+v / %v, want zero status", got, err)
	}
	stored, _, err := backend.Load(ctx, key)
	if err != nil || stored.Failures != 0 || !stored.LockedUntil.IsZero() {
		t.Fatalf("expired lock must be cleared in store, got %+v / %v", stored, err)
	}
	failures, _, err := svc.RecordFailure(ctx, key, lockout.DefaultPolicy())
	if err != nil || failures != 1 {
		t.Fatalf("failure after expiry = %d, err = %v, want 1", failures, err)
	}
}

func TestBackoffDuration(t *testing.T) {
	p := lockout.Policy{MaxFailures: 2, LockDuration: 10 * time.Minute, BackoffFactor: 2, MaxLock: time.Hour}
	svc := newService(lockout.NewMemoryBackend())
	ctx := context.Background()

	_, first, err := svc.RecordFailure(ctx, "u1", p)
	if err != nil || first != nil {
		t.Fatalf("first failure = %v / %v", first, err)
	}
	_, second, err := svc.RecordFailure(ctx, "u1", p)
	if err != nil || second == nil || time.Until(*second) < 9*time.Minute {
		t.Fatalf("first lock should be ~10m, got %v / %v", second, err)
	}
	for i := 0; i < 4; i++ {
		_, until, err := svc.RecordFailure(ctx, "u1", p)
		if err != nil {
			t.Fatal(err)
		}
		if i == 3 && (until == nil || time.Until(*until) > time.Hour+time.Minute) {
			t.Fatalf("lock should be capped at 1h, got %v", until)
		}
	}
}

// 回归：生产登录路径在锁到期后会调用 Check 归零 failures；第二轮再次打满 MaxFailures 时，
// BackoffFactor 必须按轮次真正生效，Clear 后才重置轮次。
func TestBackoffFactorEscalatesAcrossExpiredLockRounds(t *testing.T) {
	now := time.Now().UTC()
	mem := lockout.NewMemoryBackendWithClock(func() time.Time { return now })
	svc := newService(mem)
	ctx := context.Background()
	p := lockout.Policy{MaxFailures: 2, LockDuration: 10 * time.Minute, BackoffFactor: 2, MaxLock: time.Hour}

	// 第 1 轮锁定：10m
	_, _, _ = svc.RecordFailure(ctx, "u_round", p)
	_, round1, err := svc.RecordFailure(ctx, "u_round", p)
	if err != nil || round1 == nil || round1.Sub(now) != 10*time.Minute {
		t.Fatalf("round 1 lock = %v / %v, want 10m", round1, err)
	}

	// 锁到期并经 Check 归零 Failures
	now = now.Add(11 * time.Minute)
	st, err := svc.Check(ctx, "u_round")
	if err != nil || st.Locked || st.Failures != 0 {
		t.Fatalf("post-expiry Check = %+v / %v", st, err)
	}

	// 第 2 轮锁定：应按 BackoffFactor=2 升级为 20m
	_, _, _ = svc.RecordFailure(ctx, "u_round", p)
	_, round2, err := svc.RecordFailure(ctx, "u_round", p)
	if err != nil || round2 == nil || round2.Sub(now) != 20*time.Minute {
		t.Fatalf("round 2 lock = %v (dur=%v) / %v, want 20m", round2, round2.Sub(now), err)
	}

	// Clear 后重新从第 1 轮（10m）起算
	if err := svc.Clear(ctx, "u_round"); err != nil {
		t.Fatal(err)
	}
	_, _, _ = svc.RecordFailure(ctx, "u_round", p)
	_, resetRound, err := svc.RecordFailure(ctx, "u_round", p)
	if err != nil || resetRound == nil || resetRound.Sub(now) != 10*time.Minute {
		t.Fatalf("post-clear lock = %v / %v, want 10m", resetRound, err)
	}
}

// TestInvalidPolicyFailsClosed：策略是必需值，空策略不再静默回落默认值。
func TestInvalidPolicyFailsClosed(t *testing.T) {
	svc := newService(lockout.NewMemoryBackend())
	_, _, err := svc.RecordFailure(context.Background(), "u1", lockout.Policy{})
	api, ok := err.(*response.APIError)
	if !ok || api.Code != response.CodeStateUnavailable {
		t.Fatalf("invalid policy must fail closed with 503, got %v", err)
	}
}

func TestRecordFailurePolicyOverride(t *testing.T) {
	svc := newService(lockout.NewMemoryBackend())
	ctx := context.Background()
	key := "t1:u1"
	custom := lockout.Policy{MaxFailures: 2, LockDuration: 3 * time.Minute, BackoffFactor: 1, MaxLock: 24 * time.Hour}

	_, until, err := svc.RecordFailure(ctx, key, custom)
	if err != nil || until != nil {
		t.Fatalf("first failure = %v / %v, want no lock", until, err)
	}
	failures, until, err := svc.RecordFailure(ctx, key, custom)
	if err != nil || failures != 2 || until == nil {
		t.Fatalf("second failure = %d / %v / %v", failures, until, err)
	}
	if d := time.Until(*until); d < 2*time.Minute || d > 3*time.Minute {
		t.Fatalf("lock duration = %v, want ~3min (tenant policy)", d)
	}
}

// TestLockUntilMatchesPolicyRule 锁定到期计算规则：首轮 base，逐轮 *factor，封顶 maxLock。
// 真库一致性由 contract_test.go 的共享用例守护。
func TestLockUntilMatchesPolicyRule(t *testing.T) {
	p := lockout.Policy{MaxFailures: 2, LockDuration: 10 * time.Minute, BackoffFactor: 2, MaxLock: time.Hour}
	svc := newService(lockout.NewMemoryBackend())
	ctx := context.Background()
	_, first, _ := svc.RecordFailure(ctx, "rule-u1", p)
	if first != nil {
		t.Fatalf("first failure must not lock, got %v", first)
	}
	_, second, _ := svc.RecordFailure(ctx, "rule-u1", p)
	if second == nil || time.Until(*second) < 9*time.Minute {
		t.Fatalf("2nd failure should lock ~10m, got %v", second)
	}
	for failures := 3; failures <= 8; failures++ {
		_, until, err := svc.RecordFailure(ctx, "rule-u1", p)
		if err != nil || until == nil {
			t.Fatalf("failure %d should lock: %v / %v", failures, until, err)
		}
		if failures >= 8 && time.Until(*until) > time.Hour+time.Minute {
			t.Fatalf("failure %d lock should be capped at 1h, got %v", failures, until)
		}
	}
}

// failingBackend 让所有读写都失败，验证三个操作都不吞错误。
type failingBackend struct{ err error }

func (b failingBackend) Load(context.Context, string) (lockout.State, time.Time, error) {
	return lockout.State{}, time.Time{}, b.err
}
func (b failingBackend) LoadMany(context.Context, []string) ([]lockout.State, time.Time, error) {
	return nil, time.Time{}, b.err
}
func (b failingBackend) CompareAndSwap(context.Context, string, string, lockout.State, time.Time) (bool, error) {
	return false, b.err
}
func (b failingBackend) Clear(context.Context, string) error { return b.err }

func TestBackendErrorsAreNotSwallowed(t *testing.T) {
	boom := errors.New("redis down")
	svc := newService(failingBackend{err: boom})
	ctx := context.Background()
	cases := []struct {
		name string
		call func() error
	}{
		{"check", func() error { _, err := svc.Check(ctx, "k"); return err }},
		{"check many", func() error { _, err := svc.CheckMany(ctx, []string{"k"}); return err }},
		{"record", func() error { _, _, err := svc.RecordFailure(ctx, "k", lockout.DefaultPolicy()); return err }},
		{"clear", func() error { return svc.Clear(ctx, "k") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			api, ok := err.(*response.APIError)
			if !ok || api.Code != response.CodeStateUnavailable || !errors.Is(err, boom) {
				t.Fatalf("%s must fail closed with 503 and keep cause, got %v", tc.name, err)
			}
		})
	}
}

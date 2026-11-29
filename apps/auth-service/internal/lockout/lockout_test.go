package lockout_test

import (
	"context"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
)

func TestLockAfterThreshold(t *testing.T) {
	svc := lockout.NewService(lockout.NewMemoryStore(), lockout.DefaultPolicy())
	ctx := context.Background()
	key := "u1"

	for i := 1; i < 5; i++ {
		failures, until, err := svc.RecordFailure(ctx, key)
		if err != nil || failures != i || until != nil {
			t.Fatalf("failure %d: failures=%d until=%v err=%v", i, failures, until, err)
		}
	}
	failures, until, err := svc.RecordFailure(ctx, key)
	if err != nil || failures != 5 || until == nil {
		t.Fatalf("5th failure should lock: failures=%d until=%v err=%v", failures, until, err)
	}
	st, _ := svc.Check(ctx, key)
	if !st.Locked {
		t.Fatal("account should be locked")
	}
}

func TestClearUnlocks(t *testing.T) {
	svc := lockout.NewService(lockout.NewMemoryStore(), lockout.DefaultPolicy())
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		svc.RecordFailure(ctx, "u1")
	}
	svc.Clear(ctx, "u1")
	st, _ := svc.Check(ctx, "u1")
	if st.Locked || st.Failures != 0 {
		t.Fatalf("after clear: %+v", st)
	}
}

func TestExpiredLockResetsCounter(t *testing.T) {
	store := lockout.NewMemoryStore()
	svc := lockout.NewService(store, lockout.DefaultPolicy())
	ctx := context.Background()
	// 直接写入已过期的锁定状态
	past := time.Now().Add(-time.Minute)
	store.RecordFailure(ctx, "u1", past)
	failures, _, _ := svc.RecordFailure(ctx, "u1")
	if failures != 1 {
		t.Fatalf("expired lock should reset counter, got %d", failures)
	}
}

// TestCheckClearsExpiredLock 守 P0 死锁的锁过期一半：Check 发现锁到期必须在
// 存储层归零失败计数，否则 captcha_after 阈值会永久命中（返回 Locked=false
// 但 Failures 仍是旧值），SSO 端点无 captcha 时用户永远过不了密码比对。
func TestCheckClearsExpiredLock(t *testing.T) {
	store := lockout.NewMemoryStore()
	svc := lockout.NewService(store, lockout.DefaultPolicy())
	ctx := context.Background()
	key := "u-expired"

	// 5 次失败触发锁定，再把到期时间改到过去。
	for i := 0; i < 5; i++ {
		if _, err := store.RecordFailure(ctx, key, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-time.Minute)
	if _, err := store.RecordFailure(ctx, key, past); err != nil {
		t.Fatal(err)
	}

	st, err := svc.Check(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if st.Locked || st.Failures != 0 || st.LockedUntil != nil {
		t.Fatalf("expired lock Check = %+v, want zero status", st)
	}
	stored, err := store.Get(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Failures != 0 || stored.LockedUntil != nil {
		t.Fatalf("expired lock must be cleared in store, got %+v", stored)
	}
	// 清零后下一次失败必须从 1 开始，而不是接着旧的 6 累加。
	failures, _, err := svc.RecordFailure(ctx, key)
	if err != nil || failures != 1 {
		t.Fatalf("failure after expiry = %d, err = %v, want 1", failures, err)
	}
}

func TestBackoffDuration(t *testing.T) {
	p := lockout.Policy{MaxFailures: 2, LockDuration: 10 * time.Minute, BackoffFactor: 2, MaxLock: time.Hour}
	svc := lockout.NewService(lockout.NewMemoryStore(), p)
	ctx := context.Background()

	_, first, _ := svc.RecordFailure(ctx, "u1") // 1st, no lock
	_ = first
	_, second, _ := svc.RecordFailure(ctx, "u1") // 2nd -> lock 10m
	if second == nil || time.Until(*second) < 9*time.Minute {
		t.Fatalf("first lock should be ~10m, got %v", second)
	}
	// 5 more failures -> round 3 -> capped at 1h
	for i := 0; i < 4; i++ {
		_, until, _ := svc.RecordFailure(ctx, "u1")
		if i == 3 && (until == nil || time.Until(*until) > time.Hour+time.Minute) {
			t.Fatalf("lock should be capped at 1h, got %v", until)
		}
	}
}

func TestDefaultPolicyAppliedWhenZero(t *testing.T) {
	svc := lockout.NewService(lockout.NewMemoryStore(), lockout.Policy{})
	ctx := context.Background()
	for i := 0; i < 4; i++ {
		svc.RecordFailure(ctx, "u1")
	}
	_, until, _ := svc.RecordFailure(ctx, "u1")
	if until == nil {
		t.Fatal("default policy max_failures=5 should lock on 5th")
	}
}

// TestRecordFailurePolicyOverride 租户策略覆盖进程默认值：阈值与锁定时长生效。
func TestRecordFailurePolicyOverride(t *testing.T) {
	svc := lockout.NewService(lockout.NewMemoryStore(), lockout.DefaultPolicy()) // 默认 5 次 / 15min
	ctx := context.Background()
	key := "t1:u1"

	// 租户配置：2 次锁定 / 3 分钟 / 不递增。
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
// 该规则在 RedisStore 的 Lua 脚本中复刻，此测试锁定 Go 侧语义，
// 真库一致性由 TestRedisLuaMatchesGoLockRule 守护。
func TestLockUntilMatchesPolicyRule(t *testing.T) {
	p := lockout.Policy{MaxFailures: 2, LockDuration: 10 * time.Minute, BackoffFactor: 2, MaxLock: time.Hour}
	svc := lockout.NewService(lockout.NewMemoryStore(), p)
	ctx := context.Background()
	_, first, _ := svc.RecordFailure(ctx, "rule-u1")
	if first != nil {
		t.Fatalf("first failure must not lock, got %v", first)
	}
	_, second, _ := svc.RecordFailure(ctx, "rule-u1")
	if second == nil || time.Until(*second) < 9*time.Minute {
		t.Fatalf("2nd failure should lock ~10m, got %v", second)
	}
	// failures=4 → round=2 → 20m；failures=8 → round=4 → 80m capped 1h。
	for failures := 3; failures <= 8; failures++ {
		_, until, _ := svc.RecordFailure(ctx, "rule-u1")
		if until == nil {
			t.Fatalf("failure %d should lock", failures)
		}
		if failures >= 8 && time.Until(*until) > time.Hour+time.Minute {
			t.Fatalf("failure %d lock should be capped at 1h, got %v", failures, until)
		}
	}
}

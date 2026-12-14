package lockout

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis"
	"github.com/redis/go-redis/v9"
)

// 两个 adapter 跨同一个 Backend seam。Redis 用例跑真实 Lua（miniredis
// 内置 Lua 解释器），不是 Go 规则的镜像实现。
var contractBackends = []struct {
	name  string
	build func(t *testing.T, base time.Time) (Backend, func(time.Time))
}{
	{
		name: "memory",
		build: func(t *testing.T, base time.Time) (Backend, func(time.Time)) {
			current := base
			return NewMemoryBackendWithClock(func() time.Time { return current }),
				func(next time.Time) { current = next }
		},
	},
	{
		name: "redis-lua",
		build: func(t *testing.T, base time.Time) (Backend, func(time.Time)) {
			mr, err := miniredis.Run()
			if err != nil {
				t.Fatal(err)
			}
			rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
			t.Cleanup(func() {
				_ = rdb.Close()
				mr.Close()
			})
			mr.SetTime(base)
			current := base
			return NewRedisBackend(rdb), func(next time.Time) {
				mr.FastForward(next.Sub(current)) // TTL 倒计时
				mr.SetTime(next)                  // Redis TIME
				current = next
			}
		},
	},
}

// TestSharedBackoffSequence 用同一组策略让两个 adapter 产生相同退避序列。
// 亚秒基准时长必须保留，不能像旧 Lua 那样被 int64(duration/time.Second) 截断。
func TestSharedBackoffSequence(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	policy := Policy{
		MaxFailures: 2, LockDuration: 1500 * time.Millisecond,
		BackoffFactor: 2, MaxLock: 5 * time.Second,
	}
	// max=2 时 round=(failures-max)/max+1：2~3 次首轮，4~5 次次轮，6 次封顶。
	want := []time.Duration{0, 1500 * time.Millisecond, 1500 * time.Millisecond, 3 * time.Second, 3 * time.Second, 5 * time.Second}

	for _, bc := range contractBackends {
		t.Run(bc.name, func(t *testing.T) {
			backend, _ := bc.build(t, base)
			svc := NewService(backend, DefaultRetention)
			ctx := context.Background()
			for i, expected := range want {
				failures, until, err := svc.RecordFailure(ctx, "shared-seq", policy)
				if err != nil || failures != i+1 {
					t.Fatalf("failure %d: failures=%d err=%v", i+1, failures, err)
				}
				var got time.Duration
				if until != nil {
					got = until.Sub(base)
				}
				if got != expected {
					t.Fatalf("failure %d lock = %v, want %v", i+1, got, expected)
				}
			}
		})
	}
}

// TestSharedExpiredLockReset：两条 adapter 都必须在锁到期后归零并重新计数。
func TestSharedExpiredLockReset(t *testing.T) {
	base := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	policy := Policy{MaxFailures: 2, LockDuration: 1500 * time.Millisecond, BackoffFactor: 2, MaxLock: 5 * time.Second}

	for _, bc := range contractBackends {
		t.Run(bc.name, func(t *testing.T) {
			backend, advance := bc.build(t, base)
			svc := NewService(backend, DefaultRetention)
			ctx := context.Background()
			if _, _, err := svc.RecordFailure(ctx, "expired", policy); err != nil {
				t.Fatal(err)
			}
			if _, until, err := svc.RecordFailure(ctx, "expired", policy); err != nil || until == nil {
				t.Fatalf("second failure should lock: %v / %v", until, err)
			}
			advance(base.Add(2 * time.Second))
			st, err := svc.Check(ctx, "expired")
			if err != nil || st.Locked || st.Failures != 0 {
				t.Fatalf("expired lock = %+v / %v, want zero", st, err)
			}
			failures, until, err := svc.RecordFailure(ctx, "expired", policy)
			if err != nil || failures != 1 || until != nil {
				t.Fatalf("failure after expiry = %d / %v / %v", failures, until, err)
			}
		})
	}
}

// TestSharedSubsecondTTL：CAS 传入的 TTL 必须原样落到存储，1500ms 不能变 1s。
func TestSharedSubsecondTTL(t *testing.T) {
	base := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	for _, bc := range contractBackends {
		t.Run(bc.name, func(t *testing.T) {
			backend, advance := bc.build(t, base)
			ctx := context.Background()
			want := State{Failures: 3, Token: "seed-token"}
			if ok, err := backend.CompareAndSwap(ctx, "ttl", "", want, base.Add(1500*time.Millisecond)); err != nil || !ok {
				t.Fatalf("seed: ok=%v err=%v", ok, err)
			}
			advance(base.Add(time.Second))
			got, _, err := backend.Load(ctx, "ttl")
			if err != nil || got.Token != want.Token || got.Failures != 3 {
				t.Fatalf("1s into a 1500ms TTL lost state: %+v / %v", got, err)
			}
			advance(base.Add(2 * time.Second))
			got, _, err = backend.Load(ctx, "ttl")
			if err != nil || got.Token != "" {
				t.Fatalf("state must expire after 1500ms: %+v / %v", got, err)
			}
		})
	}
}

// TestSharedCASRejectsStaleToken：Clear 后旧 token 不得复活已清零的计数。
func TestSharedCASRejectsStaleToken(t *testing.T) {
	base := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	for _, bc := range contractBackends {
		t.Run(bc.name, func(t *testing.T) {
			backend, _ := bc.build(t, base)
			ctx := context.Background()
			stored, _, err := backend.Load(ctx, "stale")
			if err != nil {
				t.Fatal(err)
			}
			first := State{Failures: 1, Token: "first"}
			if ok, err := backend.CompareAndSwap(ctx, "stale", stored.Token, first, base.Add(time.Hour)); err != nil || !ok {
				t.Fatalf("first write: ok=%v err=%v", ok, err)
			}
			if err := backend.Clear(ctx, "stale"); err != nil {
				t.Fatal(err)
			}
			stale := State{Failures: 9, Token: "stale"}
			if ok, err := backend.CompareAndSwap(ctx, "stale", first.Token, stale, base.Add(time.Hour)); err != nil || ok {
				t.Fatalf("stale token must not resurrect state: ok=%v err=%v", ok, err)
			}
		})
	}
}

// TestSharedLoadManyAcrossChunkBoundary：批量读必须按 keys 顺序返回状态，
// 跨过 loadBatchSize 的分片边界也不能错位或漏读。两条 adapter 行为一致。
func TestSharedLoadManyAcrossChunkBoundary(t *testing.T) {
	base := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	for _, bc := range contractBackends {
		t.Run(bc.name, func(t *testing.T) {
			backend, _ := bc.build(t, base)
			ctx := context.Background()
			total := loadBatchSize + 3
			keys := make([]string, total)
			for i := range keys {
				keys[i] = fmt.Sprintf("many-%d", i)
			}
			for i, key := range keys {
				st := State{Failures: i + 1, Token: fmt.Sprintf("tok-%d", i)}
				if ok, err := backend.CompareAndSwap(ctx, key, "", st, base.Add(time.Hour)); err != nil || !ok {
					t.Fatalf("seed %s: ok=%v err=%v", key, ok, err)
				}
			}
			states, now, err := backend.LoadMany(ctx, keys)
			if err != nil {
				t.Fatal(err)
			}
			if !now.Equal(base) {
				t.Fatalf("batch time = %v, want %v", now, base)
			}
			if len(states) != total {
				t.Fatalf("states = %d, want %d", len(states), total)
			}
			for i, st := range states {
				if st.Failures != i+1 || st.Token != fmt.Sprintf("tok-%d", i) {
					t.Fatalf("state %d = %+v, want failures=%d", i, st, i+1)
				}
			}
		})
	}
}

// TestSharedLoadManyKeepsAbsentKeysZero：批量读里不存在的 key 必须是零状态，
// 不能因为前一个 key 的状态而串位。
func TestSharedLoadManyKeepsAbsentKeysZero(t *testing.T) {
	base := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	for _, bc := range contractBackends {
		t.Run(bc.name, func(t *testing.T) {
			backend, _ := bc.build(t, base)
			ctx := context.Background()
			seeded := State{Failures: 2, Token: "seeded"}
			if ok, err := backend.CompareAndSwap(ctx, "present", "", seeded, base.Add(time.Hour)); err != nil || !ok {
				t.Fatalf("seed: ok=%v err=%v", ok, err)
			}
			states, _, err := backend.LoadMany(ctx, []string{"absent", "present", "absent"})
			if err != nil {
				t.Fatal(err)
			}
			if len(states) != 3 {
				t.Fatalf("states = %d, want 3", len(states))
			}
			if states[0].Token != "" || states[0].Failures != 0 || states[2].Token != "" {
				t.Fatalf("absent keys leaked state: %+v", states)
			}
			if states[1].Token != "seeded" || states[1].Failures != 2 {
				t.Fatalf("present key lost state: %+v", states[1])
			}
		})
	}
}

// TestRedisScriptOwnsNoBackoffRule：退避公式若被重新塞回 Lua，本测试立即失败。
// 规则只能有一份，Lua 只做 token CAS 与字段搬运。
func TestRedisScriptOwnsNoBackoffRule(t *testing.T) {
	for _, forbidden := range []string{"maxFailures", "factor", "round", "baseSec", "HINCRBY", "lockedUntil"} {
		if strings.Contains(compareAndSwapSource, forbidden) {
			t.Fatalf("Lua CAS script reintroduced rule token %q", forbidden)
		}
	}
	if !strings.Contains(loadSource, "redis.call('TIME')") {
		t.Fatal("Redis must supply authoritative time in Load")
	}
	if !strings.Contains(compareAndSwapSource, "'PEXPIREAT'") {
		t.Fatal("Redis CAS must preserve the caller-supplied absolute expiry")
	}
}

package loginrisk

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis"
	"github.com/redis/go-redis/v9"
)

// 核心失败次数规则不依赖任何外部适配器，Noop 下也必须成立。
func TestNoopFailedAttemptsThreshold(t *testing.T) {
	for _, tc := range []struct {
		name      string
		failures  int
		threshold int
		want      bool
	}{
		{"below threshold", 2, 3, false},
		{"at threshold", 3, 3, true},
		{"threshold disabled", 10, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := Noop{}.Assess(context.Background(), Signal{
				Failures: tc.failures, Threshold: tc.threshold,
			})
			if v.Challenge != tc.want {
				t.Fatalf("challenge = %v, want %v (reasons=%v)", v.Challenge, tc.want, v.Reasons)
			}
			if tc.want && (len(v.Reasons) != 1 || v.Reasons[0] != "failed_attempts") {
				t.Fatalf("reasons = %v", v.Reasons)
			}
		})
	}
}

// 设备事实缺失时跳过全部 Redis 规则，但必须留下可观测的 reason，
// 否则反向代理未透传真实 IP 会让整站风控静默失效。
func TestAssessMissingDeviceIsObservable(t *testing.T) {
	v := New(nil).Assess(context.Background(), Signal{
		TenantID: "t1", Identifier: "alice", Threshold: 3, Failures: 0, IP: "",
	})
	if v.Challenge {
		t.Fatal("no signal available, must not challenge")
	}
	found := false
	for _, r := range v.Reasons {
		if r == "signal_unavailable:device" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing device must be recorded in reasons, got %v", v.Reasons)
	}
}

// 有设备但无 Redis 适配器：辅助信号不可用靠 Redis 分支跳过，不应 panic。
func TestAssessWithoutRedisSkipsAuxiliary(t *testing.T) {
	v := New(nil).Assess(context.Background(), Signal{
		TenantID: "t1", IP: "1.2.3.4", UserAgent: "ua", Threshold: 3, Failures: 3,
	})
	if !v.Challenge || len(v.Reasons) != 1 || v.Reasons[0] != "failed_attempts" {
		t.Fatalf("verdict = %+v", v)
	}
}

// 设备事实缺失时不写 loginfacts：空 IP 成员会污染历史，让下一次真实登录
// 误判为「新 IP + 新设备」，触发不必要的 step-up。
func TestRecordSuccessSkipsMissingDevice(t *testing.T) {
	srv, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	rdb := redis.NewClient(&redis.Options{Addr: srv.Addr()})
	defer rdb.Close()
	svc := New(rdb)
	ctx := context.Background()

	if err := svc.RecordSuccess(ctx, "t1", "u1", "", "ua"); err != nil {
		t.Fatal(err)
	}
	known, err := svc.knownDevices(ctx, "t1", "u1")
	if err != nil {
		t.Fatal(err)
	}
	if len(known) != 0 {
		t.Fatalf("empty device must not be recorded, got %v", known)
	}

	// 有设备时正常写入，历史可用于下一次风险判断。
	if err := svc.RecordSuccess(ctx, "t1", "u1", "198.51.100.7", "ua"); err != nil {
		t.Fatal(err)
	}
	known, err = svc.knownDevices(ctx, "t1", "u1")
	if err != nil {
		t.Fatal(err)
	}
	if len(known) != 1 {
		t.Fatalf("device fact not recorded, got %v", known)
	}
}

func newRiskTestService(t *testing.T, start time.Time) (*Service, *time.Time) {
	t.Helper()
	srv, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	rdb := redis.NewClient(&redis.Options{Addr: srv.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	now := start
	svc := New(rdb)
	svc.now = func() time.Time { return now }
	return svc, &now
}

func hasReason(v Verdict, reason string) bool {
	for _, r := range v.Reasons {
		if r == reason {
			return true
		}
	}
	return false
}

// 持续的新失败不能顺延旧失败的窗口：窗口内旧记录按记录时间滑出。
func TestRecordFailureRollingWindowDoesNotExtendOldFailures(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	svc, now := newRiskTestService(t, t0)
	sig := Signal{TenantID: "t1", IP: "203.0.113.10", Identifier: "alice", Threshold: 3}

	for i := 0; i < IPFailureThreshold; i++ {
		if err := svc.RecordFailure(ctx, "t1", sig.IP, sig.Identifier); err != nil {
			t.Fatal(err)
		}
	}
	if v := svc.Assess(ctx, sig); !hasReason(v, "ip_failure_rate") {
		t.Fatalf("threshold failures must trigger ip_failure_rate, got %+v", v)
	}

	// 10 分钟后新增一次失败：旧失败仍在 15 分钟窗口内，仍应触发。
	*now = t0.Add(10 * time.Minute)
	if err := svc.RecordFailure(ctx, "t1", sig.IP, sig.Identifier); err != nil {
		t.Fatal(err)
	}
	if v := svc.Assess(ctx, sig); !hasReason(v, "ip_failure_rate") {
		t.Fatalf("old failures still inside window, got %+v", v)
	}

	// 再过一个窗口：t0 的失败已滑出，只剩 t0+10m 的 1 次，不应再触发。
	*now = t0.Add(16 * time.Minute)
	v := svc.Assess(ctx, sig)
	if hasReason(v, "ip_failure_rate") || hasReason(v, "identifier_spray") {
		t.Fatalf("old failures must slide out even after later activity, got %+v", v)
	}
}

// 共享 NAT 下持续低频失败：每个窗口内计数始终很小，不能长期累计触发验证码。
func TestSharedNATSustainedLowFrequencyFailuresDoNotAccumulate(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	svc, now := newRiskTestService(t, t0)
	sig := Signal{TenantID: "t1", IP: "198.51.100.20", Identifier: "shared-nat-user", Threshold: 3}

	for i := 0; i < 12; i++ {
		*now = t0.Add(time.Duration(i) * 10 * time.Minute)
		if err := svc.RecordFailure(ctx, "t1", sig.IP, sig.Identifier); err != nil {
			t.Fatal(err)
		}
		if v := svc.Assess(ctx, sig); v.Challenge {
			t.Fatalf("low-frequency failures must not accumulate at step %d (%s): %+v", i, now.Format(time.RFC3339), v)
		}
	}
}

// 无后续活动时，窗口自然过期后自动恢复。
func TestRiskWindowRecoversNaturally(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	svc, now := newRiskTestService(t, t0)
	sig := Signal{TenantID: "t1", IP: "203.0.113.30", Identifier: "alice", Threshold: 3}

	for i := 0; i < IPFailureThreshold; i++ {
		if err := svc.RecordFailure(ctx, "t1", sig.IP, sig.Identifier); err != nil {
			t.Fatal(err)
		}
	}
	if v := svc.Assess(ctx, sig); !hasReason(v, "ip_failure_rate") {
		t.Fatalf("expected challenge before window expiry, got %+v", v)
	}

	*now = t0.Add(window + time.Second)
	if v := svc.Assess(ctx, sig); v.Challenge {
		t.Fatalf("expected natural recovery after window, got %+v", v)
	}
}

// spray 集合也按滚动窗口滑出，不能被新标识符的失败永久续期。
func TestSprayWindowRollsOffIdentifiers(t *testing.T) {
	ctx := context.Background()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	svc, now := newRiskTestService(t, t0)
	ip := "203.0.113.40"

	for i := 0; i < SprayThreshold; i++ {
		if err := svc.RecordFailure(ctx, "t1", ip, "user-"+string(rune('a'+i))); err != nil {
			t.Fatal(err)
		}
	}
	sig := Signal{TenantID: "t1", IP: ip, Identifier: "user-f", Threshold: 3}
	if v := svc.Assess(ctx, sig); !hasReason(v, "identifier_spray") {
		t.Fatalf("expected identifier_spray, got %+v", v)
	}

	*now = t0.Add(10 * time.Minute)
	if err := svc.RecordFailure(ctx, "t1", ip, "user-f"); err != nil {
		t.Fatal(err)
	}
	if v := svc.Assess(ctx, sig); !hasReason(v, "identifier_spray") {
		t.Fatalf("old identifiers still inside window, got %+v", v)
	}

	*now = t0.Add(16 * time.Minute)
	if v := svc.Assess(ctx, sig); hasReason(v, "identifier_spray") {
		t.Fatalf("old identifiers must slide out after window, got %+v", v)
	}
}

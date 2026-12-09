package loginrisk

import (
	"context"
	"testing"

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
			v, err := Noop{}.Assess(context.Background(), Signal{
				Failures: tc.failures, Threshold: tc.threshold,
			})
			if err != nil {
				t.Fatal(err)
			}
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
	v, err := New(nil).Assess(context.Background(), Signal{
		TenantID: "t1", Identifier: "alice", Threshold: 3, Failures: 0, IP: "",
	})
	if err != nil {
		t.Fatal(err)
	}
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
	v, err := New(nil).Assess(context.Background(), Signal{
		TenantID: "t1", IP: "1.2.3.4", UserAgent: "ua", Threshold: 3, Failures: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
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

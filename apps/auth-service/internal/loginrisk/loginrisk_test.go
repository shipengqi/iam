package loginrisk

import (
	"context"
	"testing"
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

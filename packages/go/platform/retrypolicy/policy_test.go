package retrypolicy

import (
	"testing"
	"time"
)

func TestBackoff(t *testing.T) {
	cases := []struct {
		name      string
		base, max time.Duration
		attempt   int
		want      time.Duration
	}{
		{"first attempt", time.Second, time.Minute, 1, time.Second},
		{"second", time.Second, time.Minute, 2, 2 * time.Second},
		{"third", time.Second, time.Minute, 3, 4 * time.Second},
		{"capped", time.Second, 5 * time.Second, 10, 5 * time.Second},
		{"uncapped", time.Second, 0, 3, 4 * time.Second},
		{"zero base stays zero", 0, 0, 4, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Backoff(tc.base, tc.attempt, tc.max); got != tc.want {
				t.Fatalf("Backoff(%v, %d, %v) = %v, want %v", tc.base, tc.attempt, tc.max, got, tc.want)
			}
		})
	}
}

func TestPolicyDefaultsAndBudget(t *testing.T) {
	p := Policy{}
	if got := p.Delay(2); got != 2*time.Second {
		t.Fatalf("default second delay = %v, want 2s", got)
	}
	if p.Exhausted(DefaultMaxAttempts-1) || !p.Exhausted(DefaultMaxAttempts) {
		t.Fatal("attempt budget boundary is wrong")
	}
	configured := Policy{MaxAttempts: 2, Base: 100 * time.Millisecond, Max: time.Second}
	if got := configured.Delay(4); got != 800*time.Millisecond {
		t.Fatalf("configured delay = %v, want 800ms (three doublings)", got)
	}
	if got := configured.Delay(5); got != time.Second {
		t.Fatalf("configured delay = %v, want 1s cap", got)
	}
}

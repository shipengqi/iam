package mfachallenge

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/response"
)

// stubPolicySource 返回固定策略或固定错误，用于验证注入 seam 的行为。
type stubPolicySource struct {
	policy Policy
	err    error
	calls  int
}

func (s *stubPolicySource) ChallengePolicy(context.Context, string) (Policy, error) {
	s.calls++
	if s.err != nil {
		return Policy{}, s.err
	}
	return s.policy, nil
}

// 租户配置的 TTL 必须同时体现在 expires_in 与存储过期时间上。
func TestPolicyCustomTTLReachesResponseAndStore(t *testing.T) {
	src := &stubPolicySource{policy: Policy{TTL: 90 * time.Second, MaxAttempts: 4}}
	s := NewMemoryStore(WithPolicySource(src))

	issued, err := s.IssueTransaction(context.Background(), Challenge{TenantID: "t_1", UserID: "u1"})
	if err != nil {
		t.Fatal(err)
	}
	if issued.ExpiresIn != 90 {
		t.Fatalf("expires_in = %d, want 90", issued.ExpiresIn)
	}
	got, err := s.Consume(context.Background(), issued.Token)
	if err != nil {
		t.Fatal(err)
	}
	if got.TTLSeconds != 90 || got.MaxAttempts != 4 {
		t.Fatalf("payload snapshot = %+v", got)
	}
	if src.calls != 1 {
		t.Fatalf("policy source calls = %d, want 1", src.calls)
	}
}

// 失败上限来自租户配置：达到即作废，attempts_left 按同一上限计算。
func TestPolicyCustomMaxAttempts(t *testing.T) {
	src := &stubPolicySource{policy: Policy{TTL: TTL, MaxAttempts: 2}}
	s := NewMemoryStore(WithPolicySource(src))
	ctx := context.Background()

	issued, err := s.IssueTransaction(ctx, Challenge{TenantID: "t_1", UserID: "u1"})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := s.Consume(ctx, issued.Token)
	if err != nil {
		t.Fatal(err)
	}

	ch.Attempts = 1
	next, err := s.Reissue(ctx, ch)
	if err != nil {
		t.Fatalf("first retry should be allowed: %v", err)
	}
	if next.AttemptsLeft != 1 {
		t.Fatalf("attempts_left = %d, want 1", next.AttemptsLeft)
	}

	// 第二次失败后 Attempts 达到上限，必须拒绝重签（401）。
	ch.Attempts = 2
	if _, err := s.Reissue(ctx, ch); err == nil {
		t.Fatal("retry beyond the configured limit must fail")
	} else {
		api, ok := err.(*response.APIError)
		if !ok || api.Code != response.CodeInvalidMFAChallenge {
			t.Fatalf("err = %v, want CodeInvalidMFAChallenge", err)
		}
	}
}

// 策略读取失败必须原样上抛，且不写入任何挑战（fail-closed）。
func TestPolicySourceFailureAbortsIssue(t *testing.T) {
	boom := response.NewAPIError(response.CodeStateUnavailable, "tenant state unavailable", nil)
	src := &stubPolicySource{err: boom}
	s := NewMemoryStore(WithPolicySource(src))

	issued, err := s.IssueTransaction(context.Background(), Challenge{TenantID: "t_1", UserID: "u1"})
	if err == nil {
		t.Fatal("issue must fail when the policy source fails")
	}
	if issued.Token != "" {
		t.Fatalf("failed issue returned a token: %q", issued.Token)
	}
	var api *response.APIError
	if !errors.As(err, &api) || api.Code != response.CodeStateUnavailable {
		t.Fatalf("err = %v, want the original 503", err)
	}
}

// 未注入 PolicySource 时行为与引入配置前完全一致。
func TestPolicyDefaultsWithoutSource(t *testing.T) {
	s := NewMemoryStore()
	issued, err := s.IssueTransaction(context.Background(), Challenge{TenantID: "t_1", UserID: "u1"})
	if err != nil {
		t.Fatal(err)
	}
	if issued.ExpiresIn != ExpiresInSeconds {
		t.Fatalf("expires_in = %d, want %d", issued.ExpiresIn, ExpiresInSeconds)
	}
	ch, err := s.Consume(context.Background(), issued.Token)
	if err != nil {
		t.Fatal(err)
	}
	if ch.MaxAttempts != MaxAttempts {
		t.Fatalf("max_attempts = %d, want %d", ch.MaxAttempts, MaxAttempts)
	}
	if ch.AttemptsLimit() != MaxAttempts {
		t.Fatalf("AttemptsLimit = %d", ch.AttemptsLimit())
	}
}

// 载荷里的策略快照优先于当前策略：一次事务内不能因中途改配置而漂移。
func TestPolicySnapshotWinsOverChangedSource(t *testing.T) {
	src := &stubPolicySource{policy: Policy{TTL: 120 * time.Second, MaxAttempts: 3}}
	s := NewMemoryStore(WithPolicySource(src))
	ctx := context.Background()

	issued, err := s.IssueTransaction(ctx, Challenge{TenantID: "t_1", UserID: "u1"})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := s.Consume(ctx, issued.Token)
	if err != nil {
		t.Fatal(err)
	}

	// 管理员在事务进行中把上限改成 10：本事务仍按签发时的 3 执行。
	src.policy = Policy{TTL: 600 * time.Second, MaxAttempts: 10}
	callsBefore := src.calls

	ch.Attempts = 3
	if _, err := s.Reissue(ctx, ch); err == nil {
		t.Fatal("snapshot limit 3 must still apply")
	}
	if src.calls != callsBefore {
		t.Fatalf("reissue must not re-read the source when the payload is complete (calls %d -> %d)",
			callsBefore, src.calls)
	}
}

// 旧载荷缺策略字段时才回落当前策略。
func TestReissueFallsBackForLegacyPayload(t *testing.T) {
	src := &stubPolicySource{policy: Policy{TTL: 60 * time.Second, MaxAttempts: 2}}
	s := NewMemoryStore(WithPolicySource(src))

	// 模拟引入字段之前签发的令牌：只有 Attempts，没有 MaxAttempts/TTLSeconds。
	legacy := Challenge{TenantID: "t_1", UserID: "u1", Attempts: 1}
	next, err := s.Reissue(context.Background(), legacy)
	if err != nil {
		t.Fatalf("legacy payload should fall back to the current policy: %v", err)
	}
	if next.ExpiresIn != 60 || next.AttemptsLeft != 1 {
		t.Fatalf("issued = %+v, want expires_in 60 and 1 attempt left", next)
	}
}

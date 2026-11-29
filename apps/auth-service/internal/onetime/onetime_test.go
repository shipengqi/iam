package onetime

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestResultAccessors(t *testing.T) {
	cases := []struct {
		r           Result
		ok          bool
		mustRetry   bool
		wantOutcome Outcome
	}{
		{Result{Outcome: OutcomeConsumed}, true, false, OutcomeConsumed},
		{Result{Outcome: OutcomeNotFound}, false, false, OutcomeNotFound},
		{Result{Outcome: OutcomeConflict, Err: errors.New("x")}, false, true, OutcomeConflict},
		{Result{Outcome: OutcomeUnavailable, Err: errors.New("x")}, false, false, OutcomeUnavailable},
	}
	for _, c := range cases {
		if c.r.OK() != c.ok || c.r.MustRetry() != c.mustRetry || c.r.Outcome != c.wantOutcome {
			t.Fatalf("Result %v: OK=%v MustRetry=%v", c.r, c.r.OK(), c.r.MustRetry())
		}
	}
	if OutcomeConsumed.String() != "Consumed" || OutcomeNotFound.String() != "NotFound" ||
		OutcomeConflict.String() != "Conflict" || OutcomeUnavailable.String() != "Unavailable" {
		t.Fatal("Outcome.String() names changed")
	}
}

func TestDigestIsStableSHA256(t *testing.T) {
	// "abc" 的 SHA-256。
	const want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if got := Digest("abc"); got != want {
		t.Fatalf("Digest(abc) = %s, want %s", got, want)
	}
	if Digest("abc") != Digest("abc") || Digest("abc") == Digest("abd") {
		t.Fatal("Digest must be deterministic and input-sensitive")
	}
}

func TestMemoryBackendSetAtExpired(t *testing.T) {
	b := NewMemoryBackend()
	ctx := context.Background()
	b.SetAt("expired", []byte(`"v"`), time.Now().Add(-time.Second))
	if _, found, err := b.GetDel(ctx, "expired"); err != nil || found {
		t.Fatalf("expired GetDel = found=%v err=%v, want false/nil", found, err)
	}
	if err := b.Set(ctx, "live", []byte(`"v"`), time.Minute); err != nil {
		t.Fatal(err)
	}
	if raw, found, err := b.GetDel(ctx, "live"); err != nil || !found || string(raw) != `"v"` {
		t.Fatalf("live GetDel = %q/%v/%v", raw, found, err)
	}
}

func TestNilAndInvalidInputsFailClosed(t *testing.T) {
	ctx := context.Background()
	var nilCred Credential = New(nil, 0)
	if err := nilCred.Issue(ctx, "k", "v", time.Minute); err == nil {
		t.Fatal("nil backend Issue must fail")
	}
	if r := nilCred.Take(ctx, "k", new(string)); r.Outcome != OutcomeUnavailable || r.Err == nil {
		t.Fatalf("nil backend Take = %v, want Unavailable", r)
	}
	cred := New(NewMemoryBackend(), 3)
	if r := cred.Take(ctx, "", new(string)); r.Outcome != OutcomeUnavailable || r.Err == nil {
		t.Fatalf("empty key Take = %v, want Unavailable", r)
	}
	if r := cred.Take(ctx, "k", nil); r.Outcome != OutcomeUnavailable || r.Err == nil {
		t.Fatalf("nil out Take = %v, want Unavailable", r)
	}
	if err := cred.Issue(ctx, "k", make(chan int), time.Minute); err == nil {
		t.Fatal("unserializable value must fail")
	}
}

func TestNewUsesDefaultAttemptsWhenNonPositive(t *testing.T) {
	backend := NewConflictBackend(2, nil)
	cred := New(backend, 0) // maxAttempts<=0 -> DefaultMaxAttempts
	ctx := context.Background()
	if err := cred.Issue(ctx, "k", "v", time.Minute); err != nil {
		t.Fatal(err)
	}
	var out string
	if r := cred.Take(ctx, "k", &out); r.Outcome != OutcomeConsumed {
		t.Fatalf("Take = %v, want Consumed with default attempts", r)
	}
	if backend.Calls() != DefaultMaxAttempts {
		t.Fatalf("calls = %d, want %d", backend.Calls(), DefaultMaxAttempts)
	}
}

func TestRedisBackendNilClientFailsClosed(t *testing.T) {
	b := NewRedisBackend(nil)
	ctx := context.Background()
	if err := b.Set(ctx, "k", []byte("v"), time.Minute); err == nil {
		t.Fatal("nil redis Set must fail")
	}
	if _, found, err := b.GetDel(ctx, "k"); err == nil || found {
		t.Fatalf("nil redis GetDel = found=%v err=%v", found, err)
	}
}

// TestRunCredentialContractOnMemory 验证三个 backend factory 都能跑同一组契约。
func TestRunCredentialContractOnMemory(t *testing.T) {
	RunCredentialContract(t, func(t *testing.T) Credential {
		return New(NewMemoryBackend(), DefaultMaxAttempts)
	})
}

// TestRunCredentialContractOnConflict 证明 ConflictBackend 也是真实 seam：
// 冲突/错误都不需要改领域 adapter 代码即可注入。
func TestRunCredentialContractOnConflict(t *testing.T) {
	RunCredentialContract(t, func(t *testing.T) Credential {
		return New(NewConflictBackend(0, nil), DefaultMaxAttempts)
	})
}

// TestCrossInstanceMemoryContract 用共享 MemoryBackend 跑 C-04。
func TestCrossInstanceMemoryContract(t *testing.T) {
	shared := NewMemoryBackend()
	RunCredentialContract(t, func(t *testing.T) Credential {
		return New(shared, DefaultMaxAttempts)
	}, WithCrossInstanceFactory(func(t *testing.T) (Credential, Credential) {
		return New(shared, DefaultMaxAttempts), New(shared, DefaultMaxAttempts)
	}))
}

// 以下测试是 §6.1「删除测试」的可执行对应物：若把四态塌缩、删掉重试循环、
// 或删掉 Memory/Conflict adapter，这些断言会失败或无法编译。

func TestDeletionFourStatesCannotBeCollapsed(t *testing.T) {
	ctx := context.Background()
	conflict := New(NewConflictBackend(99, nil), DefaultMaxAttempts)
	boom := errors.New("down")
	unavailable := New(NewConflictBackend(0, boom), DefaultMaxAttempts)
	missing := New(NewMemoryBackend(), DefaultMaxAttempts)

	var out string
	rc := conflict.Take(ctx, "k", &out)
	ru := unavailable.Take(ctx, "k", &out)
	rn := missing.Take(ctx, "k", &out)

	if rc.Outcome != OutcomeConflict || rc.Err == nil {
		t.Fatalf("conflict state lost: %v", rc)
	}
	if ru.Outcome != OutcomeUnavailable || !errors.Is(ru.Err, boom) {
		t.Fatalf("unavailable state lost: %v", ru)
	}
	if rn.Outcome != OutcomeNotFound || rn.Err != nil {
		t.Fatalf("not-found state lost: %v", rn)
	}
	if reflect.DeepEqual(rc, rn) || reflect.DeepEqual(ru, rn) {
		t.Fatal("system errors must never collapse into NotFound")
	}
}

func TestDeletionRetryLoopIsInsideModule(t *testing.T) {
	backend := NewConflictBackend(2, nil)
	cred := New(backend, DefaultMaxAttempts)
	ctx := context.Background()
	if err := cred.Issue(ctx, "k", []int{1, 2}, time.Minute); err != nil {
		t.Fatal(err)
	}
	var out []int
	r := cred.Take(ctx, "k", &out)
	if r.Outcome != OutcomeConsumed || !reflect.DeepEqual(out, []int{1, 2}) {
		t.Fatalf("retry loop removed? Take = %v, out = %v", r, out)
	}
	if backend.Calls() != 3 {
		t.Fatalf("expected exactly 3 attempts, got %d", backend.Calls())
	}
}

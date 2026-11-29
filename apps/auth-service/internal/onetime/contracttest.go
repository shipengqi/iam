package onetime

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

// contractConfig 保存契约测试的可选配置。
type contractConfig struct {
	crossInstance func(t *testing.T) (Credential, Credential)
}

// ContractOption 定制契约测试能力（目前仅跨实例共享）。
type ContractOption func(*contractConfig)

// WithCrossInstanceFactory 声明如何构造两个指向同一后端的 Credential 实例。
// Redis 支持；纯进程内 MemoryBackend 不支持，未传该选项时 C-04 会跳过。
func WithCrossInstanceFactory(f func(t *testing.T) (a, b Credential)) ContractOption {
	return func(c *contractConfig) { c.crossInstance = f }
}

// RunCredentialContract 对任意 Credential 工厂跑同一组契约用例 C-01~C-10。
//
// 每个领域 adapter 的 _test.go 都必须调用它：新增因子/渠道只加一个 factory，
// 就自动获得并发/过期/冲突/不可用全部覆盖。C-05~C-07 使用模块自带的
// ConflictBackend，与领域 factory 无关（它们守护的是 module 本身的重试语义）。
func RunCredentialContract(t *testing.T, factory func(t *testing.T) Credential, opts ...ContractOption) {
	t.Helper()
	cfg := &contractConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	if factory == nil {
		t.Fatal("RunCredentialContract: nil factory")
	}

	t.Run("C01_ConcurrentConsumeOnce", func(t *testing.T) {
		cred := factory(t)
		key := contractKey(t, "c01")
		if err := cred.Issue(context.Background(), key, "payload", time.Minute); err != nil {
			t.Fatalf("Issue: %v", err)
		}
		const n = 20
		start := make(chan struct{})
		var wg sync.WaitGroup
		var mu sync.Mutex
		consumed, notFound := 0, 0
		var unexpected []Result
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				var out string
				r := cred.Take(context.Background(), key, &out)
				mu.Lock()
				defer mu.Unlock()
				switch r.Outcome {
				case OutcomeConsumed:
					consumed++
				case OutcomeNotFound:
					notFound++
				default:
					unexpected = append(unexpected, r)
				}
			}()
		}
		close(start)
		wg.Wait()
		if consumed != 1 || notFound != n-1 || len(unexpected) != 0 {
			t.Fatalf("concurrent Take: consumed=%d notFound=%d unexpected=%v (want 1/%d/0)",
				consumed, notFound, unexpected, n-1)
		}
	})

	t.Run("C02_RepeatedConsumeIsNotFound", func(t *testing.T) {
		cred := factory(t)
		key := contractKey(t, "c02")
		if err := cred.Issue(context.Background(), key, "payload", time.Minute); err != nil {
			t.Fatalf("Issue: %v", err)
		}
		var first string
		if r := cred.Take(context.Background(), key, &first); r.Outcome != OutcomeConsumed || r.Err != nil {
			t.Fatalf("first Take = %v, want Consumed", r)
		}
		var second string
		if r := cred.Take(context.Background(), key, &second); r.Outcome != OutcomeNotFound || r.Err != nil {
			t.Fatalf("second Take = %v, want NotFound with nil error", r)
		}
	})

	t.Run("C03_ExpiredIsNotFound", func(t *testing.T) {
		cred := factory(t)
		key := contractKey(t, "c03")
		if err := cred.Issue(context.Background(), key, "payload", time.Millisecond); err != nil {
			t.Fatalf("Issue: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
		var out string
		if r := cred.Take(context.Background(), key, &out); r.Outcome != OutcomeNotFound || r.Err != nil {
			t.Fatalf("Take after expiry = %v, want NotFound with nil error", r)
		}
	})

	t.Run("C04_CrossInstanceConsume", func(t *testing.T) {
		if cfg.crossInstance == nil {
			t.Skip("factory does not declare a cross-instance backend")
		}
		a, b := cfg.crossInstance(t)
		key := contractKey(t, "c04")
		if err := a.Issue(context.Background(), key, "payload", time.Minute); err != nil {
			t.Fatalf("Issue on instance A: %v", err)
		}
		var fromA string
		if r := a.Take(context.Background(), key, &fromA); r.Outcome != OutcomeConsumed {
			t.Fatalf("Take on A = %v, want Consumed", r)
		}
		var fromB string
		if r := b.Take(context.Background(), key, &fromB); r.Outcome != OutcomeNotFound || r.Err != nil {
			t.Fatalf("Take on B = %v, want NotFound (cross-instance replay prevented)", r)
		}
	})

	t.Run("C05_ConflictRetriedThenConsumed", func(t *testing.T) {
		backend := NewConflictBackend(2, nil)
		cred := New(backend, DefaultMaxAttempts)
		key := contractKey(t, "c05")
		if err := cred.Issue(context.Background(), key, "payload", time.Minute); err != nil {
			t.Fatalf("Issue: %v", err)
		}
		var out string
		if r := cred.Take(context.Background(), key, &out); r.Outcome != OutcomeConsumed || r.Err != nil {
			t.Fatalf("Take after 2 conflicts = %v, want Consumed", r)
		}
		if got := backend.Calls(); got != DefaultMaxAttempts {
			t.Fatalf("backend GetDel calls = %d, want %d", got, DefaultMaxAttempts)
		}
	})

	t.Run("C06_ConflictExhaustionNeverLooksLikeNotFound", func(t *testing.T) {
		cred := New(NewConflictBackend(99, nil), DefaultMaxAttempts)
		key := contractKey(t, "c06")
		if err := cred.Issue(context.Background(), key, "payload", time.Minute); err != nil {
			t.Fatalf("Issue: %v", err)
		}
		var out string
		r := cred.Take(context.Background(), key, &out)
		if r.Outcome != OutcomeConflict {
			t.Fatalf("exhausted Take = %v, want Conflict", r)
		}
		if r.Err == nil {
			t.Fatal("Conflict must carry a non-nil error")
		}
		if r.Outcome == OutcomeNotFound {
			t.Fatal("conflict exhaustion MUST NOT be reported as NotFound")
		}
	})

	t.Run("C07_StorageUnavailableIsDistinct", func(t *testing.T) {
		boom := errors.New("boom: storage down")
		cred := New(NewConflictBackend(0, boom), DefaultMaxAttempts)
		key := contractKey(t, "c07")
		if err := cred.Issue(context.Background(), key, "payload", time.Minute); err != nil {
			t.Fatalf("Issue: %v", err)
		}
		var out string
		r := cred.Take(context.Background(), key, &out)
		if r.Outcome != OutcomeUnavailable {
			t.Fatalf("Take with storage error = %v, want Unavailable", r)
		}
		if r.Err == nil || !errors.Is(r.Err, boom) {
			t.Fatalf("Unavailable error = %v, want wrapped boom", r.Err)
		}
	})

	t.Run("C08_JSONRoundTrip", func(t *testing.T) {
		type payload struct {
			Name string `json:"name"`
			N    int    `json:"n"`
		}
		cred := factory(t)
		structKey, stringKey := contractKey(t, "c08struct"), contractKey(t, "c08string")
		want := payload{Name: "alice", N: 42}
		if err := cred.Issue(context.Background(), structKey, want, time.Minute); err != nil {
			t.Fatalf("Issue struct: %v", err)
		}
		if err := cred.Issue(context.Background(), stringKey, "plain", time.Minute); err != nil {
			t.Fatalf("Issue string: %v", err)
		}
		var gotStruct payload
		if r := cred.Take(context.Background(), structKey, &gotStruct); !r.OK() || gotStruct != want {
			t.Fatalf("struct roundtrip = %+v (%v), want %+v", gotStruct, r, want)
		}
		var gotString string
		if r := cred.Take(context.Background(), stringKey, &gotString); !r.OK() || gotString != "plain" {
			t.Fatalf("string roundtrip = %q (%v), want plain", gotString, r)
		}
	})

	t.Run("C09_KeyIsolation", func(t *testing.T) {
		cred := factory(t)
		keyA, keyB := contractKey(t, "c09a"), contractKey(t, "c09b")
		if err := cred.Issue(context.Background(), keyA, "A", time.Minute); err != nil {
			t.Fatalf("Issue A: %v", err)
		}
		if err := cred.Issue(context.Background(), keyB, "B", time.Minute); err != nil {
			t.Fatalf("Issue B: %v", err)
		}
		var a, b string
		if r := cred.Take(context.Background(), keyA, &a); !r.OK() || a != "A" {
			t.Fatalf("Take A = %q (%v)", a, r)
		}
		if r := cred.Take(context.Background(), keyB, &b); !r.OK() || b != "B" {
			t.Fatalf("Take B = %q (%v)", b, r)
		}
	})

	t.Run("C10_RejectsEmptyKeyAndNonPositiveTTL", func(t *testing.T) {
		cred := factory(t)
		if err := cred.Issue(context.Background(), "", "payload", time.Minute); err == nil {
			t.Fatal("Issue with empty key must fail")
		}
		if err := cred.Issue(context.Background(), contractKey(t, "c10"), "payload", 0); err == nil {
			t.Fatal("Issue with zero ttl must fail")
		}
	})
}

// contractKey 为每次契约测试生成互不冲突的 key，避免 Redis 残留影响断言。
func contractKey(t *testing.T, suffix string) string {
	t.Helper()
	return fmt.Sprintf("iam:onetime:contract:%s:%s:%d", t.Name(), suffix, time.Now().UnixNano())
}

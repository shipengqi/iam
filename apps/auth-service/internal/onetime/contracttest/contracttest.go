// Package contracttest 承载 onetime 的契约测试入口。
//
// 它被单独拆成子包，是因为协议实现（RunCredentialContract）必须 import testing：
// 放在 internal/onetime 里会把 testing 编进任何引用 onetime 的生产二进制。
// 本包只被各 adapter 的 _test.go 引用，生产代码永不 import，因此 testing
// 不会进入任何生产二进制（可用 `go list -deps ./cmd/...` 自证）。
package contracttest

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// contractConfig 保存契约测试的可选配置。
type contractConfig struct {
	crossInstance func(t *testing.T) (onetime.Credential, onetime.Credential)
}

// ContractOption 定制契约测试能力（目前仅跨实例共享）。
type ContractOption func(*contractConfig)

// WithCrossInstanceFactory 声明如何构造两个指向同一后端的 Credential 实例。
// Redis 支持；纯进程内 MemoryBackend 不支持，未传该选项时 C-04 会跳过。
func WithCrossInstanceFactory(f func(t *testing.T) (a, b onetime.Credential)) ContractOption {
	return func(c *contractConfig) { c.crossInstance = f }
}

// RunCredentialContract 对任意 Credential 工厂跑同一组契约用例 C-01~C-10。
//
// 每个领域 adapter 的 _test.go 都必须调用它：新增因子/渠道只加一个 factory，
// 就自动获得并发/过期/冲突/不可用全部覆盖。C-05~C-07 使用模块自带的
// ConflictBackend，与领域 factory 无关（它们守护的是 module 本身的重试语义）。
func RunCredentialContract(t *testing.T, factory func(t *testing.T) onetime.Credential, opts ...ContractOption) {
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
		var unexpected []onetime.Result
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
				case onetime.OutcomeConsumed:
					consumed++
				case onetime.OutcomeNotFound:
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
		if r := cred.Take(context.Background(), key, &first); r.Outcome != onetime.OutcomeConsumed || r.Err != nil {
			t.Fatalf("first Take = %v, want Consumed", r)
		}
		var second string
		if r := cred.Take(context.Background(), key, &second); r.Outcome != onetime.OutcomeNotFound || r.Err != nil {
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
		if r := cred.Take(context.Background(), key, &out); r.Outcome != onetime.OutcomeNotFound || r.Err != nil {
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
		if r := a.Take(context.Background(), key, &fromA); r.Outcome != onetime.OutcomeConsumed {
			t.Fatalf("Take on A = %v, want Consumed", r)
		}
		var fromB string
		if r := b.Take(context.Background(), key, &fromB); r.Outcome != onetime.OutcomeNotFound || r.Err != nil {
			t.Fatalf("Take on B = %v, want NotFound (cross-instance replay prevented)", r)
		}
	})

	t.Run("C05_ConflictRetriedThenConsumed", func(t *testing.T) {
		backend := onetime.NewConflictBackend(2, nil)
		cred := onetime.New(backend, onetime.DefaultMaxAttempts)
		key := contractKey(t, "c05")
		if err := cred.Issue(context.Background(), key, "payload", time.Minute); err != nil {
			t.Fatalf("Issue: %v", err)
		}
		var out string
		if r := cred.Take(context.Background(), key, &out); r.Outcome != onetime.OutcomeConsumed || r.Err != nil {
			t.Fatalf("Take after 2 conflicts = %v, want Consumed", r)
		}
		if got := backend.Calls(); got != onetime.DefaultMaxAttempts {
			t.Fatalf("backend GetDel calls = %d, want %d", got, onetime.DefaultMaxAttempts)
		}
	})

	t.Run("C06_ConflictExhaustionNeverLooksLikeNotFound", func(t *testing.T) {
		cred := onetime.New(onetime.NewConflictBackend(99, nil), onetime.DefaultMaxAttempts)
		key := contractKey(t, "c06")
		if err := cred.Issue(context.Background(), key, "payload", time.Minute); err != nil {
			t.Fatalf("Issue: %v", err)
		}
		var out string
		r := cred.Take(context.Background(), key, &out)
		if r.Outcome != onetime.OutcomeConflict {
			t.Fatalf("exhausted Take = %v, want Conflict", r)
		}
		if r.Err == nil {
			t.Fatal("Conflict must carry a non-nil error")
		}
	})

	t.Run("C07_StorageUnavailableIsDistinct", func(t *testing.T) {
		boom := errors.New("boom: storage down")
		cred := onetime.New(onetime.NewConflictBackend(0, boom), onetime.DefaultMaxAttempts)
		key := contractKey(t, "c07")
		if err := cred.Issue(context.Background(), key, "payload", time.Minute); err != nil {
			t.Fatalf("Issue: %v", err)
		}
		var out string
		r := cred.Take(context.Background(), key, &out)
		if r.Outcome != onetime.OutcomeUnavailable {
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

// AssertStateUnavailable 断言 err 是精确的 *response.APIError(503, STATE_UNAVAILABLE)。
// 用 errors.As（与 response.Fail 一致）以便同样接受被包装的精确错误，
// 但绝不放宽状态码与错误码——这是 8 个 adapter 必须保持的对外行为。
func AssertStateUnavailable(t *testing.T, err error) {
	t.Helper()
	var api *response.APIError
	if !errors.As(err, &api) || api == nil {
		t.Fatalf("err = %T(%v), want *response.APIError", err, err)
	}
	if api.HTTPStatus != 503 || api.Code != response.CodeStateUnavailable {
		t.Fatalf("err = %d/%s, want 503/%s", api.HTTPStatus, api.Code, response.CodeStateUnavailable)
	}
}

// AssertDomain 断言 err 是（或包装了）want，且没有被降级成 503 系统错误。
func AssertDomain(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("err = %v, want domain sentinel %v", err, want)
	}
	var api *response.APIError
	if errors.As(err, &api) {
		t.Fatalf("domain error must not be an APIError(503): %v", err)
	}
}

// contractKey 为每次契约测试生成互不冲突的 key，避免 Redis 残留影响断言。
func contractKey(t *testing.T, suffix string) string {
	t.Helper()
	return fmt.Sprintf("iam:onetime:contract:%s:%s:%d", t.Name(), suffix, time.Now().UnixNano())
}

package mfachallenge

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// contractConfig 保存领域契约的可选能力（跨实例、过期制造）。
type contractConfig struct {
	crossInstance func(t *testing.T) (Store, Store)
	expiring      func(t *testing.T) Store
}

// ContractOption 定制 RunChallengeContract 的可选能力。
type ContractOption func(*contractConfig)

// WithCrossInstanceFactory 声明两个指向同一后端的 Store（Redis 支持；
// 进程内 MemoryBackend 不支持，未传时 C-04 跳过）。
func WithCrossInstanceFactory(f func(t *testing.T) (a, b Store)) ContractOption {
	return func(c *contractConfig) { c.crossInstance = f }
}

// WithExpiringStoreFactory 提供短 TTL 实例，供 C-05 精确验证过期 → ErrInvalidChallenge。
func WithExpiringStoreFactory(f func(t *testing.T) Store) ContractOption {
	return func(c *contractConfig) { c.expiring = f }
}

// RunChallengeContract 对任意 Store 工厂跑同一组领域契约 C-01~C-08。
// C-06/C-07 用 onetime.ConflictBackend 直接构造 Store，与具体领域 adapter 无关：
// 它们守护的是「冲突/不可用绝不降级为无效挑战」这一结构性保证。
func RunChallengeContract(t *testing.T, factory func(t *testing.T) Store, opts ...ContractOption) {
	t.Helper()
	cfg := &contractConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	if factory == nil {
		t.Fatal("RunChallengeContract: nil factory")
	}

	t.Run("C01_IssueThenConsumeRoundTrip", func(t *testing.T) {
		s := factory(t)
		token, err := s.Issue(context.Background(), "t_contract", "u_contract")
		if err != nil || token == "" {
			t.Fatalf("Issue = %q, %v", token, err)
		}
		got, err := s.Consume(context.Background(), token)
		if err != nil {
			t.Fatalf("Consume: %v", err)
		}
		if got.TenantID != "t_contract" || got.UserID != "u_contract" {
			t.Fatalf("challenge = %+v", got)
		}
	})

	t.Run("C02_ConcurrentConsumeOnce", func(t *testing.T) {
		s := factory(t)
		token, err := s.Issue(context.Background(), "t_contract", "u_contract")
		if err != nil {
			t.Fatalf("Issue: %v", err)
		}
		const n = 16
		start := make(chan struct{})
		consumed, invalid, unexpected := 0, 0, 0
		var wg sync.WaitGroup
		var mu sync.Mutex
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, err := s.Consume(context.Background(), token)
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err == nil:
					consumed++
				case errors.Is(err, ErrInvalidChallenge):
					invalid++
				default:
					unexpected++
				}
			}()
		}
		close(start)
		wg.Wait()
		if consumed != 1 || invalid != n-1 || unexpected != 0 {
			t.Fatalf("concurrent Consume: consumed=%d invalid=%d unexpected=%d (want 1/%d/0)",
				consumed, invalid, unexpected, n-1)
		}
	})

	t.Run("C03_ReplayAndWrongTokenAreInvalid", func(t *testing.T) {
		s := factory(t)
		token, err := s.Issue(context.Background(), "t_contract", "u_contract")
		if err != nil {
			t.Fatalf("Issue: %v", err)
		}
		if _, err := s.Consume(context.Background(), token); err != nil {
			t.Fatalf("first Consume: %v", err)
		}
		if _, err := s.Consume(context.Background(), token); !errors.Is(err, ErrInvalidChallenge) {
			t.Fatalf("replay Consume = %v, want ErrInvalidChallenge", err)
		}
		if _, err := s.Consume(context.Background(), "definitely-not-a-token"); !errors.Is(err, ErrInvalidChallenge) {
			t.Fatalf("wrong token Consume = %v, want ErrInvalidChallenge", err)
		}
	})

	t.Run("C04_CrossInstanceConsume", func(t *testing.T) {
		if cfg.crossInstance == nil {
			t.Skip("factory does not declare a cross-instance backend")
		}
		a, b := cfg.crossInstance(t)
		token, err := a.Issue(context.Background(), "t_contract", "u_contract")
		if err != nil {
			t.Fatalf("Issue on instance A: %v", err)
		}
		if _, err := a.Consume(context.Background(), token); err != nil {
			t.Fatalf("Consume on A: %v", err)
		}
		if _, err := b.Consume(context.Background(), token); !errors.Is(err, ErrInvalidChallenge) {
			t.Fatalf("Consume on B = %v, want ErrInvalidChallenge (replay prevented)", err)
		}
	})

	t.Run("C05_ExpiredIsInvalid", func(t *testing.T) {
		if cfg.expiring == nil {
			t.Skip("factory does not declare a short-TTL store")
		}
		s := cfg.expiring(t)
		token, err := s.Issue(context.Background(), "t_contract", "u_contract")
		if err != nil || token == "" {
			t.Fatalf("Issue = %q, %v", token, err)
		}
		time.Sleep(5 * time.Millisecond)
		if _, err := s.Consume(context.Background(), token); !errors.Is(err, ErrInvalidChallenge) {
			t.Fatalf("Consume after expiry = %v, want ErrInvalidChallenge", err)
		}
	})

	t.Run("C06_ConflictExhaustionIs503", func(t *testing.T) {
		s := New(onetime.New(onetime.NewConflictBackend(99, nil), onetime.DefaultMaxAttempts))
		token, err := s.Issue(context.Background(), "t_contract", "u_contract")
		if err != nil {
			t.Fatalf("Issue: %v", err)
		}
		_, err = s.Consume(context.Background(), token)
		api, ok := err.(*response.APIError)
		if !ok || api.Code != response.CodeStateUnavailable || api.HTTPStatus != 503 {
			t.Fatalf("Consume on conflict = %v, want 503 STATE_UNAVAILABLE", err)
		}
		if errors.Is(err, ErrInvalidChallenge) {
			t.Fatal("conflict must NEVER be reported as ErrInvalidChallenge")
		}
	})

	t.Run("C07_StorageUnavailableIs503", func(t *testing.T) {
		boom := errors.New("boom: challenge storage down")
		s := New(onetime.New(onetime.NewConflictBackend(0, boom), onetime.DefaultMaxAttempts))
		token, err := s.Issue(context.Background(), "t_contract", "u_contract")
		if err != nil {
			t.Fatalf("Issue: %v", err)
		}
		_, err = s.Consume(context.Background(), token)
		api, ok := err.(*response.APIError)
		if !ok || api.Code != response.CodeStateUnavailable || api.HTTPStatus != 503 {
			t.Fatalf("Consume on unavailable = %v, want 503 STATE_UNAVAILABLE", err)
		}
	})

	t.Run("C08_RejectsEmptyArguments", func(t *testing.T) {
		s := factory(t)
		if _, err := s.Issue(context.Background(), "", "u_contract"); err == nil {
			t.Fatal("Issue with empty tenant must fail")
		}
		if _, err := s.Issue(context.Background(), "t_contract", ""); err == nil {
			t.Fatal("Issue with empty user must fail")
		}
		if _, err := s.Consume(context.Background(), ""); !errors.Is(err, ErrInvalidChallenge) {
			t.Fatalf("Consume with empty token = %v, want ErrInvalidChallenge", err)
		}
	})
}

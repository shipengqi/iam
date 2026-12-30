package accountrecovery

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func TestResetRejectedPasswordKeepsRecoveryLink(t *testing.T) {
	users := newTestUsers()
	user := activeUser("u1", "alice@example.com", "Old!Pass123")
	users.add(user)
	svc, _, _, _ := newTestService(users)
	ctx := domain.WithTenant(context.Background(), "t1")
	token := extractToken(t, svc, ctx)
	if err := svc.Reset(ctx, token, "weak"); err == nil {
		t.Fatal("weak password was accepted")
	}
	if err := svc.Reset(ctx, token, "New!Pass456"); err != nil {
		t.Fatalf("corrected password on the same link: %v", err)
	}
	if !passwordhash.Default().Verify(user.PasswordHash, "New!Pass456") {
		t.Fatal("corrected password was not committed")
	}
}

func resetFixture(t *testing.T) (*Service, *testUsers, *domain.User, context.Context, string) {
	t.Helper()
	users := newTestUsers()
	user := activeUser("u1", "alice@example.com", "Old!Pass123")
	users.add(user)
	svc, _, _, _ := newTestService(users)
	ctx := domain.WithTenant(context.Background(), "t1")
	return svc, users, user, ctx, extractToken(t, svc, ctx)
}

func assertRecoveryUnavailable(t *testing.T, err error) {
	t.Helper()
	var api *response.APIError
	if !errors.As(err, &api) || api.Code != response.CodeStateUnavailable {
		t.Fatalf("expected retryable 503, got %v", err)
	}
}

func TestResetIdenticalRetryDoesNotChangeCredentialsAgain(t *testing.T) {
	svc, _, user, ctx, token := resetFixture(t)
	if err := svc.Reset(ctx, token, "New!Pass456"); err != nil {
		t.Fatal(err)
	}
	hash := user.PasswordHash
	if err := svc.Reset(ctx, token, "New!Pass456"); err != nil {
		t.Fatalf("same completion could not be confirmed: %v", err)
	}
	if user.CredentialVersion != 1 || user.PasswordHash != hash {
		t.Fatal("retry changed credentials again")
	}
	if err := svc.Reset(ctx, token, "Another!Pass789"); err == nil {
		t.Fatal("completed link accepted different input")
	}
}

type failingAccountReader struct {
	UserReader
	fail bool
}

func (r *failingAccountReader) GetByID(ctx context.Context, id string) (*domain.User, error) {
	if r.fail {
		return nil, errors.New("account database unavailable")
	}
	return r.UserReader.GetByID(ctx, id)
}

func TestResetAccountReadFailurePreservesLink(t *testing.T) {
	svc, users, user, ctx, token := resetFixture(t)
	reader := &failingAccountReader{UserReader: users, fail: true}
	svc.completion = NewMemoryCompletion(reader, users)
	assertRecoveryUnavailable(t, svc.Reset(ctx, token, "New!Pass456"))
	if user.CredentialVersion != 0 {
		t.Fatal("failed account read changed generation")
	}
	reader.fail = false
	if err := svc.Reset(ctx, token, "New!Pass456"); err != nil {
		t.Fatalf("retry after account read recovered: %v", err)
	}
}

type uncertainCompletion struct {
	Completion
	failBefore, loseResponse bool
}

func (c *uncertainCompletion) Complete(ctx context.Context, change ResetChange) (ResetOutcome, error) {
	if c.failBefore {
		c.failBefore = false
		return ResetOutcome{}, response.NewAPIError(response.CodeStateUnavailable, "database unavailable", nil)
	}
	result, err := c.Completion.Complete(ctx, change)
	if err == nil && c.loseResponse {
		c.loseResponse = false
		return ResetOutcome{}, response.NewAPIError(response.CodeStateUnavailable, "commit outcome unavailable", nil)
	}
	return result, err
}

func TestResetRetriesUnavailableAndUnknownCompletion(t *testing.T) {
	for _, committed := range []bool{false, true} {
		name := "uncommitted"
		if committed {
			name = "committed-response-lost"
		}
		t.Run(name, func(t *testing.T) {
			svc, _, user, ctx, token := resetFixture(t)
			svc.completion = &uncertainCompletion{Completion: svc.completion, failBefore: !committed, loseResponse: committed}
			assertRecoveryUnavailable(t, svc.Reset(ctx, token, "New!Pass456"))
			expected := int64(0)
			if committed {
				expected = 1
			}
			if user.CredentialVersion != expected {
				t.Fatalf("unexpected partial state: %d", user.CredentialVersion)
			}
			if err := svc.Reset(ctx, token, "New!Pass456"); err != nil {
				t.Fatalf("same-link retry: %v", err)
			}
			if user.CredentialVersion != 1 {
				t.Fatal("retry duplicated generation advance")
			}
		})
	}
}

func TestResetConcurrentIdenticalRequestsCompleteOnce(t *testing.T) {
	svc, _, user, ctx, token := resetFixture(t)
	const requests = 6
	results := make(chan error, requests)
	var wg sync.WaitGroup
	for i := 0; i < requests; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); results <- svc.Reset(ctx, token, "New!Pass456") }()
	}
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	if user.CredentialVersion != 1 {
		t.Fatalf("generation advanced %d times", user.CredentialVersion)
	}
}

func TestResetReplayChecksCurrentAccountState(t *testing.T) {
	for _, state := range []string{"generation", "suspended", "deleted"} {
		t.Run(state, func(t *testing.T) {
			svc, users, user, ctx, token := resetFixture(t)
			if err := svc.Reset(ctx, token, "New!Pass456"); err != nil {
				t.Fatal(err)
			}
			switch state {
			case "generation":
				user.CredentialVersion++
			case "suspended":
				user.Status = domain.AccountSuspended
			case "deleted":
				delete(users.byID, user.ID)
			}
			if err := svc.Reset(ctx, token, "New!Pass456"); err == nil {
				t.Fatal("obsolete completion acknowledged")
			}
		})
	}
}

type unavailableResetSessions struct{ sso.Store }

func (s unavailableResetSessions) PruneStaleSessions(context.Context, string, string, int64) (int, error) {
	return 0, errors.New("redis unavailable")
}

func TestResetCleanupFailureDoesNotUndoCompletion(t *testing.T) {
	svc, _, user, ctx, token := resetFixture(t)
	svc.sessions = unavailableResetSessions{Store: svc.sessions}
	if err := svc.Reset(ctx, token, "New!Pass456"); err != nil {
		t.Fatalf("cleanup obscured committed result: %v", err)
	}
	if user.CredentialVersion != 1 || !passwordhash.Default().Verify(user.PasswordHash, "New!Pass456") {
		t.Fatal("password and generation did not commit")
	}
}

func TestResetCleanupPreservesNewGenerationSessions(t *testing.T) {
	svc, _, user, ctx, token := resetFixture(t)
	if err := svc.Reset(ctx, token, "New!Pass456"); err != nil {
		t.Fatal(err)
	}
	fresh, err := svc.sessions.Create(domain.WithCredentialVersion(ctx, user.CredentialVersion), "t1", user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Reset(ctx, token, "New!Pass456"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.sessions.Get(ctx, "t1", fresh.ID); err != nil {
		t.Fatalf("retry removed fresh login: %v", err)
	}
}

type recoveryVersionChecker struct{ users *testUsers }

func (c recoveryVersionChecker) Check(_ context.Context, _, userID string, version int64) error {
	u, ok := c.users.byID[userID]
	if !ok || u.CredentialVersion != version {
		return credentialstate.ErrInvalid
	}
	return nil
}

// R06 回归：生产装配注入的是 versionedStore，展示列表会过滤旧代际会话。
// 清理若复用 ListByUser 就永远看不到待删除记录，Redis 会话与索引会滞留。
func TestResetCleanupDeletesStaleGenerationThroughVersionedStore(t *testing.T) {
	users := newTestUsers()
	user := activeUser("u1", "alice@example.com", "Old!Pass123")
	users.add(user)
	svc, _, _, _ := newTestService(users)
	base := sso.NewMemoryStore()
	svc.sessions = sso.NewVersionedStore(base, recoveryVersionChecker{users: users})
	ctx := domain.WithTenant(context.Background(), "t1")

	oldSess, err := base.Create(domain.WithCredentialVersion(ctx, user.CredentialVersion), "t1", user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	token := extractToken(t, svc, ctx)
	if err := svc.Reset(ctx, token, "New!Pass456"); err != nil {
		t.Fatal(err)
	}
	if _, err := base.Get(ctx, "t1", oldSess.ID); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("stale session survived reset cleanup: %v", err)
	}
	if _, err := base.GetByHandle(ctx, "t1", oldSess.Handle); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("stale session handle survived reset cleanup: %v", err)
	}
	if list, err := base.ListByUser(ctx, "t1", user.ID); err != nil || len(list) != 0 {
		t.Fatalf("stale sessions remain: %+v / %v", list, err)
	}

	fresh, err := svc.sessions.Create(domain.WithCredentialVersion(ctx, user.CredentialVersion), "t1", user.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Reset(ctx, token, "New!Pass456"); err != nil {
		t.Fatal(err)
	}
	if _, err := base.Get(ctx, "t1", fresh.ID); err != nil {
		t.Fatalf("retry removed fresh generation session: %v", err)
	}
}

func TestResetExpiredAndSupersededLinksCannotRecoverResult(t *testing.T) {
	t.Run("expired", func(t *testing.T) {
		svc, _, _, ctx, token := resetFixture(t)
		backend := onetime.NewMemoryBackend()
		store := NewStore(onetime.New(backend, onetime.DefaultMaxAttempts))
		if err := store.Issue(ctx, "t1", PurposePasswordReset, HashToken(token), "u1", time.Minute); err != nil {
			t.Fatal(err)
		}
		svc.store = store
		if err := svc.Reset(ctx, token, "New!Pass456"); err != nil {
			t.Fatal(err)
		}
		backend.SetAt(redisKey("t1", PurposePasswordReset, HashToken(token)), []byte("\"u1\""), time.Now().Add(-time.Second))
		if err := svc.Reset(ctx, token, "New!Pass456"); err == nil {
			t.Fatal("expired recovery authority recovered a result")
		}
	})
	t.Run("superseded", func(t *testing.T) {
		svc, _, _, ctx, token := resetFixture(t)
		if err := svc.Reset(ctx, token, "New!Pass456"); err != nil {
			t.Fatal(err)
		}
		_ = extractToken(t, svc, ctx)
		if err := svc.Reset(ctx, token, "New!Pass456"); err == nil {
			t.Fatal("superseded recovery authority recovered a result")
		}
	})
}

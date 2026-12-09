package oidc

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func commitTestStore(t *testing.T) (*RedisRefreshStore, string, *MemoryRevocationStore) {
	t.Helper()
	revocations := NewMemoryRevocationStore()
	revocation := platformcred.New(memoryRevocationSink{store: revocations}, nil, DefaultRevocationTTL)
	one := onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts)
	store := &RedisRefreshStore{cred: one, revocation: revocation, gate: NewTestGate(nil, nil, revocations, "")}
	store.commit = newMemoryCommitBackendWithWriter(one)
	token := "refresh-" + t.Name()
	ctx := context.Background()
	if err := store.Save(ctx, token, "u1", "t1", "app1", "sess-1", 0, time.Now().Unix(), time.Hour); err != nil {
		t.Fatal(err)
	}
	return store, token, revocations
}

// rotateForTest 走生产唯一的 Commit seam。旧 consume-first Rotate 已删除，
// 测试不再覆盖一条生产永不执行的路径。
func rotateForTest(ctx context.Context, store *RedisRefreshStore, token string) (string, string, error) {
	var userID string
	responseValue, err := store.Commit(ctx, token, "app1", "", "", func(newToken string, facts RefreshFacts) (*TokenResponse, time.Time, error) {
		userID = facts.UserID
		return &TokenResponse{AccessToken: "access-" + newToken, RefreshToken: newToken,
			TokenType: "Bearer", ExpiresIn: 900, Scope: "openid"}, time.Now().Add(time.Hour), nil
	})
	if err != nil {
		return "", "", err
	}
	return responseValue.RefreshToken, userID, nil
}

func commitPrepare(calls *int) func(string, RefreshFacts) (*TokenResponse, time.Time, error) {
	return func(newToken string, _ RefreshFacts) (*TokenResponse, time.Time, error) {
		*calls++
		return &TokenResponse{AccessToken: "access-" + newToken, RefreshToken: newToken,
			TokenType: "Bearer", ExpiresIn: 900, Scope: "openid"}, time.Now().Add(15 * time.Minute), nil
	}
}

func TestC3PrepareFailureDoesNotConsumeRefreshToken(t *testing.T) {
	ctx := context.Background()
	store, token, _ := commitTestStore(t)
	calls := 0
	_, err := store.Commit(ctx, token, "app1", "req-1", "fp-1",
		func(string, RefreshFacts) (*TokenResponse, time.Time, error) {
			calls++
			return nil, time.Time{}, response.NewAPIError(response.CodeStateUnavailable, "signing failed", nil)
		})
	api, ok := err.(*response.APIError)
	if !ok || api.HTTPStatus != 503 {
		t.Fatalf("prepare failure must be 503, got %T: %v", err, err)
	}
	if calls != 1 {
		t.Fatalf("prepare calls = %d", calls)
	}
	// 旧 token 仍可正常轮换，未被消费。
	if _, _, err := rotateForTest(ctx, store, token); err != nil {
		t.Fatalf("old refresh token must remain valid after prepare failure: %v", err)
	}
}

func TestC3SameRequestRecoversSameResult(t *testing.T) {
	ctx := context.Background()
	store, token, _ := commitTestStore(t)
	calls := 0
	first, err := store.Commit(ctx, token, "app1", "req-1", "fp-1", commitPrepare(&calls))
	if err != nil {
		t.Fatal(err)
	}
	second, err := store.Commit(ctx, token, "app1", "req-1", "fp-1", commitPrepare(&calls))
	if err != nil {
		t.Fatalf("same-request recovery failed: %v", err)
	}
	if calls != 1 {
		t.Fatalf("recovery must not rotate again, prepare calls = %d", calls)
	}
	if first.AccessToken != second.AccessToken || first.RefreshToken != second.RefreshToken {
		t.Fatalf("recovered credentials differ: %+v vs %+v", first, second)
	}
	if second.ExpiresIn > first.ExpiresIn || second.ExpiresIn < 0 {
		t.Fatalf("expires_in must be remaining time, first=%d second=%d", first.ExpiresIn, second.ExpiresIn)
	}
	// 恢复出来的 refresh token 本身是已提交的当前凭据，可以继续正常轮换。
	if _, _, err := rotateForTest(ctx, store, second.RefreshToken); err != nil {
		t.Fatalf("committed refresh token must be usable: %v", err)
	}
}

func TestC3RecoveryRechecksCurrentValidity(t *testing.T) {
	ctx := context.Background()
	store, token, _ := commitTestStore(t)
	calls := 0
	if _, err := store.Commit(ctx, token, "app1", "req-1", "fp-1", commitPrepare(&calls)); err != nil {
		t.Fatal(err)
	}
	if err := store.revocation.Revoke(ctx, platformcred.Scope{
		TenantID: "t1", UserID: "u1", SessionID: "sess-1",
		Target: platformcred.TargetSession, Reason: platformcred.ReasonLogout,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Commit(ctx, token, "app1", "req-1", "fp-1", commitPrepare(&calls)); !errors.Is(err, ErrRefreshInvalid) {
		t.Fatalf("cached result must not bypass session revocation, got %v", err)
	}
}

// scriptedCommitState 只在测试里改写 seam 的原子结果，不触碰后端私有状态；
// 所有断言仍通过 Refresh Operation 的公开结果完成。
type scriptedCommitState struct {
	refreshCommitState
	lease            *leaseOutcome
	result           *refreshResult
	commitErr        error
	commitWriteFirst bool
}

func (s *scriptedCommitState) Acquire(ctx context.Context, binding refreshBinding, ttl time.Duration) (leaseOutcome, error) {
	if s.lease != nil {
		return *s.lease, nil
	}
	return s.refreshCommitState.Acquire(ctx, binding, ttl)
}

func (s *scriptedCommitState) Result(ctx context.Context, binding refreshBinding) (refreshResult, bool, error) {
	if s.result != nil {
		return *s.result, true, nil
	}
	return s.refreshCommitState.Result(ctx, binding)
}

func (s *scriptedCommitState) Commit(ctx context.Context, binding refreshBinding, input refreshCommitInput) (commitOutcome, error) {
	if s.commitWriteFirst {
		if _, err := s.refreshCommitState.Commit(ctx, binding, input); err != nil {
			return commitConflict, err
		}
	}
	if s.commitErr != nil {
		return commitConflict, s.commitErr
	}
	return s.refreshCommitState.Commit(ctx, binding, input)
}

func TestC3DifferentRequestConcurrentIsConflict(t *testing.T) {
	ctx := context.Background()
	store, token, _ := commitTestStore(t)
	other := leaseDifferentOperation
	store.commit = &scriptedCommitState{refreshCommitState: store.commit, lease: &other}
	calls := 0
	_, err := store.Commit(ctx, token, "app1", "req-1", "fp-1", commitPrepare(&calls))
	if !errors.Is(err, ErrRefreshConflict) {
		t.Fatalf("different concurrent request must be identifiable conflict, got %v", err)
	}
	if calls != 0 {
		t.Fatal("conflict must not sign a competing branch")
	}
}

func TestC3ResultWindowExpiryIsExplicit(t *testing.T) {
	ctx := context.Background()
	store, token, _ := commitTestStore(t)
	stale := refreshResult{
		RequestID: "req-1", Fingerprint: "fp-1", OldTokenDigest: onetime.Digest(token),
		CommittedAt: time.Now().Add(-ResultRecoveryWindow - time.Second),
	}
	store.commit = &scriptedCommitState{refreshCommitState: store.commit, result: &stale}
	calls := 0
	_, err := store.Commit(ctx, token, "app1", "req-1", "fp-1", commitPrepare(&calls))
	if !errors.Is(err, ErrRefreshResultExpired) {
		t.Fatalf("expired result must be explicit, got %v", err)
	}
	if calls != 0 {
		t.Fatal("expired result must not trigger another rotation")
	}
}

func TestC3SameIDDifferentParametersCannotShareResult(t *testing.T) {
	ctx := context.Background()
	store, token, revocations := commitTestStore(t)
	calls := 0
	first, err := store.Commit(ctx, token, "app1", "req-1", "fp-1", commitPrepare(&calls))
	if err != nil {
		t.Fatal(err)
	}
	// 同 ID 不同参数得到不同的结果 key；旧 token 已是 used，按 family 重放处理。
	_, err = store.Commit(ctx, token, "app1", "req-1", "fp-2", commitPrepare(&calls))
	if !errors.Is(err, ErrRefreshInvalid) {
		t.Fatalf("different fingerprint must not obtain old result, got %v", err)
	}
	if calls != 1 {
		t.Fatalf("no second signing allowed, calls = %d", calls)
	}
	revoked, err := revocations.IsRevoked(ctx, TokenClaims{TenantID: "t1", FamilyID: token})
	if err != nil || !revoked {
		t.Fatalf("confirmed replay must revoke family, revoked=%v err=%v", revoked, err)
	}
	// 已提交的结果本身仍是当前凭据，不受该 family 判定影响（后继 token 仍在原 family）。
	_ = first
}

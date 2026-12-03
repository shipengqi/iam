package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

// testCommitStateContract 是两种后端必须通过的一组原子结果用例：
// 同 ID / 不同 ID 抢占、结果往返和条件提交。测试只观察 seam 的结果。
func testCommitStateContract(t *testing.T, state refreshCommitState, prepareOld func(context.Context, refreshBinding, refreshRecord), cleanup func()) {
	t.Helper()
	ctx := context.Background()
	if cleanup != nil {
		defer cleanup()
	}
	binding := refreshBinding{
		Token: "contract-token-" + strings.ReplaceAll(t.Name(), "/", "-"),
		ClientID: "app1", RequestID: "req-1", Fingerprint: "fp-1",
	}
	other := binding
	other.RequestID = "req-2"

	if _, found, err := state.Result(ctx, binding); err != nil || found {
		t.Fatalf("fresh binding must have no result, found=%v err=%v", found, err)
	}
	lease, err := state.Acquire(ctx, binding, ResultRecoveryWindow)
	if err != nil || lease != leaseAcquired {
		t.Fatalf("first acquire = %v, %v; want acquired", lease, err)
	}
	lease, err = state.Acquire(ctx, binding, ResultRecoveryWindow)
	if err != nil || lease != leaseSameOperation {
		t.Fatalf("same request acquire = %v, %v; want same-operation", lease, err)
	}
	lease, err = state.Acquire(ctx, other, ResultRecoveryWindow)
	if err != nil || lease != leaseDifferentOperation {
		t.Fatalf("different request acquire = %v, %v; want different-operation", lease, err)
	}
	if err := state.Release(ctx, binding); err != nil {
		t.Fatal(err)
	}
	lease, err = state.Acquire(ctx, other, ResultRecoveryWindow)
	if err != nil || lease != leaseAcquired {
		t.Fatalf("other request may acquire after release: %v, %v", lease, err)
	}
	lease, err = state.Acquire(ctx, binding, ResultRecoveryWindow)
	if err != nil || lease != leaseDifferentOperation {
		t.Fatalf("released request must now be a different operation: %v, %v", lease, err)
	}
	if err := state.Release(ctx, other); err != nil {
		t.Fatal(err)
	}

	rec := refreshRecord{UserID: "u1", TenantID: "t1", ClientID: "app1", FamilyID: "fam",
		ExpiresAt: time.Now().Add(time.Hour), CredentialVersion: 1}
	prepareOld(ctx, binding, rec)
	if err := state.Seed(ctx, binding, rec, time.Hour); err != nil {
		t.Fatal(err)
	}
	input := refreshCommitInput{
		NewToken: binding.Token + "-next",
		Used:     refreshRecord{UserID: "u1", TenantID: "t1", FamilyID: "fam", Used: true, ExpiresAt: rec.ExpiresAt},
		Next:     rec,
		Result: refreshResult{
			RequestID: binding.RequestID, Fingerprint: binding.Fingerprint,
			OldTokenDigest: binding.digest(), NewToken: binding.Token + "-next",
			CommittedAt: time.Now().UTC(), Facts: RefreshFacts{UserID: "u1", TenantID: "t1"},
		},
		OldTTL: time.Hour, ResultTTL: ResultRecoveryWindow,
	}
	outcome, err := state.Commit(ctx, binding, input)
	if err != nil || outcome != commitOK {
		t.Fatalf("conditional commit = %v, %v; want OK", outcome, err)
	}
	result, found, err := state.Result(ctx, binding)
	if err != nil || !found {
		t.Fatalf("committed result must be recoverable, found=%v err=%v", found, err)
	}
	if result.RequestID != binding.RequestID || result.NewToken != input.NewToken {
		t.Fatalf("result binding changed: %+v", result)
	}
	if _, found, err := state.Result(ctx, other); err != nil || found {
		t.Fatalf("other request must not see the result, found=%v err=%v", found, err)
	}
}

func TestRefreshCommitStateContractMemory(t *testing.T) {
	state := newMemoryCommitBackend()
	testCommitStateContract(t, state, func(context.Context, refreshBinding, refreshRecord) {}, nil)
}

func TestRefreshCommitStateContractRedis(t *testing.T) {
	addr := os.Getenv("B1_REDIS_ADDR")
	if addr == "" {
		t.Skip("B1_REDIS_ADDR is required for the Redis commit-state contract")
	}
	ctx := context.Background()
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	defer rdb.Close()
	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Skipf("Redis unavailable: %v", err)
	}
	state := NewRedisCommitBackend(rdb)
	prepareOld := func(ctx context.Context, binding refreshBinding, rec refreshRecord) {
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		if err := rdb.Set(ctx, refreshTokenKey(binding.Token), raw, time.Hour).Err(); err != nil {
			t.Fatal(err)
		}
	}
	testCommitStateContract(t, state, prepareOld, func() {
		binding := refreshBinding{Token: "contract-token-" + strings.ReplaceAll(t.Name(), "/", "-"),
			ClientID: "app1", RequestID: "req-1", Fingerprint: "fp-1"}
		_ = rdb.Del(context.Background(), refreshTokenKey(binding.Token),
			refreshTokenKey(binding.Token+"-next"), refreshInflightKey(binding),
			refreshInflightKey(refreshBinding{Token: binding.Token, ClientID: binding.ClientID,
				RequestID: "req-2", Fingerprint: binding.Fingerprint}),
			refreshResultKey(binding)).Err()
	})
}

func TestRefreshOperationSecondWriteFailureDoesNotConsumeOldToken(t *testing.T) {
	ctx := context.Background()
	store, token, _ := commitTestStore(t)
	backend := store.commit.(*memoryCommitBackend)
	var newToken string
	calls := 0
	backend.writeHook = func(key string) error {
		if newToken != "" && key == refreshTokenKey(newToken) {
			return errors.New("second write failed")
		}
		return nil
	}
	prepare := func(token string, _ RefreshFacts) (*TokenResponse, time.Time, error) {
		newToken = token
		calls++
		return &TokenResponse{AccessToken: "access-" + token, RefreshToken: token}, time.Now().Add(time.Minute), nil
	}
	if _, err := store.Commit(ctx, token, "app1", "req-1", "fp-1", prepare); err == nil {
		t.Fatal("failed second write must surface an error")
	}
	if calls != 1 {
		t.Fatalf("prepare calls = %d, want 1", calls)
	}
	// 旧记录被回滚，仍可正常走 consume-first 轮换。
	if _, _, _, _, _, _, _, err := store.Rotate(ctx, token); err != nil {
		t.Fatalf("old token must remain usable after rollback: %v", err)
	}
}

func TestRefreshOperationUnknownCommitOutcomeRecoversResult(t *testing.T) {
	ctx := context.Background()
	store, token, _ := commitTestStore(t)
	state := &scriptedCommitState{
		refreshCommitState: store.commit,
		commitWriteFirst:   true,
		commitErr:          errors.New("commit result unknown"),
	}
	store.SetCommitBackend(state)
	calls := 0
	responseValue, err := store.Commit(ctx, token, "app1", "req-1", "fp-1", commitPrepare(&calls))
	if err != nil {
		t.Fatalf("unknown outcome must recover committed result: %v", err)
	}
	if responseValue == nil || responseValue.RefreshToken == "" {
		t.Fatalf("recovered response missing: %+v", responseValue)
	}
	if calls != 1 {
		t.Fatalf("recovery must not sign again, prepare calls = %d", calls)
	}
}

func TestRefreshOperationSameOperationLeaseIsNotTreatedAsAcquired(t *testing.T) {
	ctx := context.Background()
	store, token, _ := commitTestStore(t)
	binding := refreshBinding{Token: token, ClientID: "app1", RequestID: "req-1", Fingerprint: "fp-1"}
	if _, err := store.commit.Acquire(ctx, binding, ResultRecoveryWindow); err != nil {
		t.Fatal(err)
	}
	calls := 0
	_, err := store.Commit(ctx, token, "app1", "req-1", "fp-1", commitPrepare(&calls))
	if !errors.Is(err, ErrRefreshConflict) {
		t.Fatalf("in-progress same request without a result must be a conflict, got %v", err)
	}
	if calls != 0 {
		t.Fatalf("in-progress request must not sign a second branch, calls = %d", calls)
	}
}

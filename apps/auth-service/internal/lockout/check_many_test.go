package lockout_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// batchCounter 区分单键 Load 与批量 LoadMany：AUTH-24 的回归点是
// 「一次 CheckMany 只产生一次批量往返」，到期归零才允许回到单键路径。
type batchCounter struct {
	inner   lockout.Backend
	loads   int
	batches int
	err     error
}

func (b *batchCounter) Load(ctx context.Context, key string) (lockout.State, time.Time, error) {
	b.loads++
	return b.inner.Load(ctx, key)
}

func (b *batchCounter) LoadMany(ctx context.Context, keys []string) ([]lockout.State, time.Time, error) {
	b.batches++
	if b.err != nil {
		return nil, time.Time{}, b.err
	}
	return b.inner.LoadMany(ctx, keys)
}

func (b *batchCounter) CompareAndSwap(ctx context.Context, key, token string, next lockout.State, expiresAt time.Time) (bool, error) {
	return b.inner.CompareAndSwap(ctx, key, token, next, expiresAt)
}

func (b *batchCounter) Clear(ctx context.Context, key string) error {
	return b.inner.Clear(ctx, key)
}

func TestCheckManyReadsOncePerBatch(t *testing.T) {
	ctx := context.Background()
	backend := &batchCounter{inner: lockout.NewMemoryBackend()}
	svc := lockout.NewService(backend, lockout.DefaultRetention)
	until := time.Now().UTC().Add(time.Hour)
	locked := lockout.State{Failures: 5, LockedUntil: until, Token: "locked"}
	if ok, err := backend.CompareAndSwap(ctx, "locked", "", locked, until.Add(time.Hour)); err != nil || !ok {
		t.Fatalf("seed: ok=%v err=%v", ok, err)
	}

	got, err := svc.CheckMany(ctx, []string{"locked", "absent", "locked"})
	if err != nil {
		t.Fatal(err)
	}
	if backend.batches != 1 || backend.loads != 0 {
		t.Fatalf("batch=%d loads=%d, want 1 batch and no per-key load", backend.batches, backend.loads)
	}
	if len(got) != 2 {
		t.Fatalf("statuses = %d, want 2 unique keys", len(got))
	}
	if !got["locked"].Locked || got["locked"].LockedUntil == nil || !got["locked"].LockedUntil.Equal(until) {
		t.Fatalf("locked key = %+v", got["locked"])
	}
	if absent, ok := got["absent"]; !ok || absent.Locked || absent.Failures != 0 {
		t.Fatalf("absent key = %+v (present=%v)", absent, ok)
	}
}

func TestCheckManyEmptyIsNoOp(t *testing.T) {
	backend := &batchCounter{inner: lockout.NewMemoryBackend()}
	svc := lockout.NewService(backend, lockout.DefaultRetention)
	got, err := svc.CheckMany(context.Background(), nil)
	if err != nil || len(got) != 0 {
		t.Fatalf("empty batch = %+v / %v", got, err)
	}
	if backend.batches != 0 {
		t.Fatalf("empty batch touched backend %d times", backend.batches)
	}
}

// TestCheckManyResetsExpiredLock：批量读遇到到期锁必须归零失败计数，
// 否则 captcha_after 阈值会永久命中。
func TestCheckManyResetsExpiredLock(t *testing.T) {
	ctx := context.Background()
	backend := &batchCounter{inner: lockout.NewMemoryBackend()}
	svc := lockout.NewService(backend, lockout.DefaultRetention)
	expired := time.Now().UTC().Add(-time.Minute)
	if ok, err := backend.CompareAndSwap(ctx, "expired", "",
		lockout.State{Failures: 5, LockedUntil: expired, Token: "seed"}, time.Now().UTC().Add(time.Hour)); err != nil || !ok {
		t.Fatalf("seed: ok=%v err=%v", ok, err)
	}
	got, err := svc.CheckMany(ctx, []string{"expired"})
	if err != nil {
		t.Fatal(err)
	}
	if got["expired"].Locked || got["expired"].Failures != 0 {
		t.Fatalf("expired lock = %+v, want zero", got["expired"])
	}
	if backend.batches != 1 || backend.loads != 1 {
		t.Fatalf("batch=%d loads=%d, want 1 batch + 1 single-key reset", backend.batches, backend.loads)
	}
	failures, until, err := svc.RecordFailure(ctx, "expired", lockout.DefaultPolicy())
	if err != nil || failures != 1 || until != nil {
		t.Fatalf("failure after expiry = %d / %v / %v", failures, until, err)
	}
}

func TestCheckManyFailsClosed(t *testing.T) {
	boom := errors.New("redis down")
	backend := &batchCounter{inner: lockout.NewMemoryBackend(), err: boom}
	svc := lockout.NewService(backend, lockout.DefaultRetention)
	got, err := svc.CheckMany(context.Background(), []string{"k"})
	api, ok := err.(*response.APIError)
	if !ok || api.Code != response.CodeStateUnavailable || !errors.Is(err, boom) {
		t.Fatalf("batch read failure must be 503 with cause: %v", err)
	}
	if got != nil {
		t.Fatalf("failure returned statuses: %+v", got)
	}
}

// TestCheckManyMatchesCheck：批量结果必须与逐 key Check 完全一致，
// 否则管理面看到的锁状态会和登录链路看到的不是同一份事实。
func TestCheckManyMatchesCheck(t *testing.T) {
	ctx := context.Background()
	base := lockout.NewMemoryBackend()
	svc := lockout.NewService(base, lockout.DefaultRetention)
	until := time.Now().UTC().Add(time.Hour)
	if ok, err := base.CompareAndSwap(ctx, "locked", "",
		lockout.State{Failures: 4, LockedUntil: until, Token: "locked"}, until.Add(time.Hour)); err != nil || !ok {
		t.Fatalf("seed: ok=%v err=%v", ok, err)
	}
	if ok, err := base.CompareAndSwap(ctx, "counting", "",
		lockout.State{Failures: 2, Token: "counting"}, until.Add(time.Hour)); err != nil || !ok {
		t.Fatalf("seed: ok=%v err=%v", ok, err)
	}
	keys := []string{"locked", "counting", "absent"}
	batch, err := svc.CheckMany(ctx, keys)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		single, err := svc.Check(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		got := batch[key]
		if got.Locked != single.Locked || got.Failures != single.Failures {
			t.Fatalf("%s batch=%+v single=%+v", key, got, single)
		}
		if (got.LockedUntil == nil) != (single.LockedUntil == nil) {
			t.Fatalf("%s until batch=%v single=%v", key, got.LockedUntil, single.LockedUntil)
		}
		if got.LockedUntil != nil && !got.LockedUntil.Equal(*single.LockedUntil) {
			t.Fatalf("%s until batch=%v single=%v", key, got.LockedUntil, single.LockedUntil)
		}
	}
}

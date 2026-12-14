package grpcserver_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/grpcserver"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// countingLockoutUsers 记录批量读次数与入参：AUTH-24 的回归点是
// 「一次 RPC 只取一次用户」，不是逐用户 GetByID。
type countingLockoutUsers struct {
	users   map[string]*domain.User
	err     error
	calls   int
	lastIDs []string
	tenants []string
}

func (c *countingLockoutUsers) GetByIDs(ctx context.Context, ids []string) (map[string]*domain.User, error) {
	c.calls++
	c.lastIDs = append([]string(nil), ids...)
	tenant, _ := domain.TenantIDFromContext(ctx)
	c.tenants = append(c.tenants, tenant)
	if c.err != nil {
		return nil, c.err
	}
	out := make(map[string]*domain.User, len(ids))
	for _, id := range ids {
		if u, ok := c.users[id]; ok {
			out[id] = u
		}
	}
	return out, nil
}

// countingLockoutStore 记录批量读次数与每批 key，验证 4N 次 Check 已收敛为
// 一次 CheckMany。
type countingLockoutStore struct {
	statuses map[string]lockout.Status
	err      error
	calls    int
	batches  [][]string
}

func (c *countingLockoutStore) CheckMany(_ context.Context, keys []string) (map[string]lockout.Status, error) {
	c.calls++
	c.batches = append(c.batches, append([]string(nil), keys...))
	if c.err != nil {
		return nil, c.err
	}
	out := make(map[string]lockout.Status, len(keys))
	for _, key := range keys {
		if st, ok := c.statuses[key]; ok {
			out[key] = st
		}
	}
	return out, nil
}

func (c *countingLockoutStore) Clear(context.Context, string) error { return nil }

func TestReadAndClearLockoutsUseTargetTenantAndAllIdentifiers(t *testing.T) {
	user := &domain.User{ID: "u1", TenantID: "t1", Username: "alice", Email: "alice@example.com"}
	store := lockout.NewMemoryBackend()
	until := time.Now().UTC().Add(time.Hour)
	seeded := lockout.State{Failures: 5, LockedUntil: until, Token: "seed"}
	if ok, err := store.CompareAndSwap(context.Background(), lockout.IdentifierKey("t1", user.Email), "", seeded, until.Add(time.Hour)); err != nil || !ok {
		t.Fatalf("seed locked state: ok=%v err=%v", ok, err)
	}
	locks := lockout.NewService(store, lockout.DefaultRetention)
	users := &countingLockoutUsers{users: map[string]*domain.User{user.ID: user}}
	server := newTestServer(grpcserver.ServerDeps{Admission: tenantadmission.NewStubAdmission(), Lockouts: locks, LockoutUsers: users})
	request := &authpb.GetUserLockoutsRequest{TenantId: "t1", UserIds: []string{"u1"}}
	response, err := server.GetUserLockouts(context.Background(), request)
	if err != nil || response.States["u1"].LockedUntilUnix != until.Unix() {
		t.Fatalf("identifier lock must be visible: %+v %v", response, err)
	}
	if _, err := server.ClearLockout(context.Background(), &authpb.ClearLockoutRequest{TenantId: "t1", UserId: "u1"}); err != nil {
		t.Fatal(err)
	}
	response, err = server.GetUserLockouts(context.Background(), request)
	if err != nil || response.States["u1"].LockedUntilUnix != 0 {
		t.Fatalf("identifier lock survived unlock: %+v %v", response, err)
	}
	if users.calls != 3 {
		t.Fatalf("user reads = %d, want 1 per RPC (read, clear, read)", users.calls)
	}
	if users.tenants[0] != "t1" {
		t.Fatalf("user read used tenant %q, want t1", users.tenants[0])
	}
	_, err = server.GetUserLockouts(domain.WithTenant(context.Background(), "other"), request)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant context accepted: %v", err)
	}
}

// TestGetUserLockoutsBatchesUsersAndKeys 是 AUTH-24 的核心回归：200 个用户的
// 读必须是一次用户查询 + 一次锁批量读，而不是 N 次 SQL + 4N 次 Redis。
func TestGetUserLockoutsBatchesUsersAndKeys(t *testing.T) {
	users := map[string]*domain.User{
		"u1": {ID: "u1", TenantID: "t1", Username: "alice", Email: "alice@example.com"},
		"u2": {ID: "u2", TenantID: "t1", Phone: "13800000002"},
		"u3": {ID: "u3", TenantID: "t1", Username: "carol"},
	}
	later := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
	earlier := later.Add(-time.Hour)
	reader := &countingLockoutUsers{users: users}
	store := &countingLockoutStore{statuses: map[string]lockout.Status{
		lockout.UserKey("t1", "u1"):                      {Locked: true, LockedUntil: &earlier},
		lockout.IdentifierKey("t1", "alice@example.com"): {Locked: true, LockedUntil: &later},
		lockout.IdentifierKey("t1", "13800000002"):       {Locked: true, LockedUntil: &earlier},
	}}
	server := newTestServer(grpcserver.ServerDeps{
		Admission: tenantadmission.NewStubAdmission(), Lockouts: store, LockoutUsers: reader,
	})
	response, err := server.GetUserLockouts(context.Background(), &authpb.GetUserLockoutsRequest{
		TenantId: "t1", UserIds: []string{"u1", "u2", "u3", "u1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if reader.calls != 1 {
		t.Fatalf("user reads = %d, want 1 batch call", reader.calls)
	}
	if len(reader.lastIDs) != 3 {
		t.Fatalf("batched ids = %v, want 3 unique ids", reader.lastIDs)
	}
	if store.calls != 1 {
		t.Fatalf("lockout reads = %d, want 1 batch call", store.calls)
	}
	// u1 = userID + email + username，u2 = userID + phone，u3 = userID + username。
	if got := len(store.batches[0]); got != 3+2+2 {
		t.Fatalf("batched keys = %d, want 7: %v", got, store.batches[0])
	}
	if got := response.States["u1"].LockedUntilUnix; got != later.Unix() {
		t.Fatalf("u1 locked until %d, want max of identifier keys %d", got, later.Unix())
	}
	if got := response.States["u2"].LockedUntilUnix; got != earlier.Unix() {
		t.Fatalf("u2 locked until %d, want %d", got, earlier.Unix())
	}
	if got := response.States["u3"].LockedUntilUnix; got != 0 {
		t.Fatalf("unlocked user reported until %d, want 0", got)
	}
}

// TestGetUserLockoutsResetsExpiredLock：批量读不能把已到期的锁报成锁定，
// 也不能保留失败计数（captcha_after 会因此永久命中）。
func TestGetUserLockoutsResetsExpiredLock(t *testing.T) {
	user := &domain.User{ID: "u1", TenantID: "t1", Username: "alice"}
	store := lockout.NewMemoryBackend()
	expired := time.Now().UTC().Add(-time.Minute)
	if ok, err := store.CompareAndSwap(context.Background(), lockout.UserKey("t1", "u1"), "",
		lockout.State{Failures: 5, LockedUntil: expired, Token: "seed"}, time.Now().UTC().Add(time.Hour)); err != nil || !ok {
		t.Fatalf("seed expired lock: ok=%v err=%v", ok, err)
	}
	locks := lockout.NewService(store, lockout.DefaultRetention)
	server := newTestServer(grpcserver.ServerDeps{
		Admission: tenantadmission.NewStubAdmission(), Lockouts: locks,
		LockoutUsers: &countingLockoutUsers{users: map[string]*domain.User{user.ID: user}},
	})
	response, err := server.GetUserLockouts(context.Background(), &authpb.GetUserLockoutsRequest{
		TenantId: "t1", UserIds: []string{"u1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := response.States["u1"].LockedUntilUnix; got != 0 {
		t.Fatalf("expired lock reported until %d, want 0", got)
	}
	after, err := locks.Check(context.Background(), lockout.UserKey("t1", "u1"))
	if err != nil {
		t.Fatal(err)
	}
	if after.Locked || after.Failures != 0 {
		t.Fatalf("expired lock not reset: %+v", after)
	}
}

// TestGetUserLockoutsFailsClosedOnUnreadableUsers：用户缺失、跨租户、批量读失败
// 都不能退化成「未锁定」。
func TestGetUserLockoutsFailsClosedOnUnreadableUsers(t *testing.T) {
	request := &authpb.GetUserLockoutsRequest{TenantId: "t1", UserIds: []string{"u1"}}
	cases := []struct {
		name   string
		reader grpcserver.LockoutUserReader
		store  grpcserver.LockoutStore
	}{
		{
			name:   "missing user",
			reader: &countingLockoutUsers{users: map[string]*domain.User{}},
			store:  &countingLockoutStore{},
		},
		{
			name: "other tenant user",
			reader: &countingLockoutUsers{users: map[string]*domain.User{
				"u1": {ID: "u1", TenantID: "t2"},
			}},
			store: &countingLockoutStore{},
		},
		{
			name:   "user read error",
			reader: &countingLockoutUsers{err: errors.New("db down")},
			store:  &countingLockoutStore{},
		},
		{
			name: "lockout read error",
			reader: &countingLockoutUsers{users: map[string]*domain.User{
				"u1": {ID: "u1", TenantID: "t1"},
			}},
			store: &countingLockoutStore{err: errors.New("redis down")},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := newTestServer(grpcserver.ServerDeps{
				Admission: tenantadmission.NewStubAdmission(), Lockouts: tc.store, LockoutUsers: tc.reader,
			})
			response, err := server.GetUserLockouts(context.Background(), request)
			if status.Code(err) != codes.Unavailable || response != nil {
				t.Fatalf("unreadable user must fail closed: resp=%+v err=%v", response, err)
			}
		})
	}
}

func TestGetUserLockoutsRejectsInvalidInput(t *testing.T) {
	reader := &countingLockoutUsers{users: map[string]*domain.User{"u1": {ID: "u1", TenantID: "t1"}}}
	store := &countingLockoutStore{}
	server := newTestServer(grpcserver.ServerDeps{
		Admission: tenantadmission.NewStubAdmission(), Lockouts: store, LockoutUsers: reader,
	})
	cases := []*authpb.GetUserLockoutsRequest{
		{TenantId: "", UserIds: []string{"u1"}},
		{TenantId: "t1", UserIds: make([]string, 201)},
		{TenantId: "t1", UserIds: []string{"u1", ""}},
	}
	for _, request := range cases {
		if _, err := server.GetUserLockouts(context.Background(), request); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("invalid request accepted: %+v -> %v", request, err)
		}
	}
	if store.calls != 0 || reader.calls != 0 {
		t.Fatalf("invalid input reached storage: user=%d lockout=%d", reader.calls, store.calls)
	}
}

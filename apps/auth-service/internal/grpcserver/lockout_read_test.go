package grpcserver_test

import (
	"context"
	"errors"
	"github.com/iam-platform/iam/apps/auth-service/internal/grpcserver"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"testing"
	"time"
)

type scopedLockoutUsers struct{ user *domain.User }

func (s scopedLockoutUsers) GetByID(ctx context.Context, _ string) (*domain.User, error) {
	tenant, _ := domain.TenantIDFromContext(ctx)
	if tenant != s.user.TenantID {
		return nil, errors.New("missing or wrong tenant context")
	}
	return s.user, nil
}

func TestReadAndClearLockoutsUseTargetTenantAndAllIdentifiers(t *testing.T) {
	user := &domain.User{ID: "u1", TenantID: "t1", Username: "alice", Email: "alice@example.com"}
	store := lockout.NewMemoryBackend()
	until := time.Now().UTC().Add(time.Hour)
	seeded := lockout.State{Failures: 5, LockedUntil: until, Token: "seed"}
	if ok, err := store.CompareAndSwap(context.Background(), lockout.IdentifierKey("t1", user.Email), "", seeded, until.Add(time.Hour)); err != nil || !ok {
		t.Fatalf("seed locked state: ok=%v err=%v", ok, err)
	}
	locks := lockout.NewService(store, lockout.DefaultRetention)
	server := newTestServer(grpcserver.ServerDeps{Admission: tenantadmission.NewStubAdmission(), Lockouts: locks, LockoutUsers: scopedLockoutUsers{user}})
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
	_, err = server.GetUserLockouts(domain.WithTenant(context.Background(), "other"), request)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant context accepted: %v", err)
	}
}

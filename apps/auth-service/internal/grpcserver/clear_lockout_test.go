package grpcserver_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/grpcserver"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type recordingClearer struct {
	keys []string
	err  error
}

func (c *recordingClearer) Clear(_ context.Context, key string) error {
	c.keys = append(c.keys, key)
	return c.err
}

func (c *recordingClearer) Check(context.Context, string) (lockout.Status, error) {
	return lockout.Status{}, nil
}

type staticLockoutUsers struct {
	user *domain.User
	err  error
}

func (s *staticLockoutUsers) GetByID(context.Context, string) (*domain.User, error) {
	return s.user, s.err
}

func TestClearLockoutRemovesUserAndAllIdentifierKeys(t *testing.T) {
	clearer := &recordingClearer{}
	srv := grpcserver.NewServer(nil, nil, nil, tenantadmission.NewStubAdmission())
	srv.SetLockout(clearer, &staticLockoutUsers{user: &domain.User{
		ID: "u1", TenantID: "t_1", Phone: "13800000001", Email: "a@x.com", Username: "alice",
	}})
	resp, err := srv.ClearLockout(context.Background(), &authpb.ClearLockoutRequest{TenantId: "t_1", UserId: "u1"})
	if err != nil || resp == nil || !resp.GetCleared() {
		t.Fatalf("clear lockout: resp=%+v err=%v", resp, err)
	}
	want := []string{
		lockout.UserKey("t_1", "u1"),
		lockout.IdentifierKey("t_1", "13800000001"),
		lockout.IdentifierKey("t_1", "a@x.com"),
		lockout.IdentifierKey("t_1", "alice"),
	}
	if !reflect.DeepEqual(clearer.keys, want) {
		t.Fatalf("cleared keys = %v, want %v", clearer.keys, want)
	}
}

func TestClearLockoutFailsClosed(t *testing.T) {
	srv := grpcserver.NewServer(nil, nil, nil, tenantadmission.NewStubAdmission())
	// 未注入依赖不得返回成功——否则管理员看到「解锁成功」而用户仍被锁。
	_, err := srv.ClearLockout(context.Background(), &authpb.ClearLockoutRequest{TenantId: "t_1", UserId: "u1"})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("missing dependencies must fail closed: %v", err)
	}

	clearer := &recordingClearer{err: errors.New("redis down")}
	srv.SetLockout(clearer, &staticLockoutUsers{user: &domain.User{ID: "u1", TenantID: "t_1"}})
	_, err = srv.ClearLockout(context.Background(), &authpb.ClearLockoutRequest{TenantId: "t_1", UserId: "u1"})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("backend failure must be Unavailable, not success: %v", err)
	}

	// 跨区租户不得解锁。
	adm := tenantadmission.NewStubAdmission()
	adm.SetErr(tenantadmission.RegionDenial())
	regional := grpcserver.NewServer(nil, nil, nil, adm)
	regional.SetLockout(&recordingClearer{}, &staticLockoutUsers{})
	_, err = regional.ClearLockout(context.Background(), &authpb.ClearLockoutRequest{TenantId: "t_1", UserId: "u1"})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-region unlock must be denied: %v", err)
	}
}

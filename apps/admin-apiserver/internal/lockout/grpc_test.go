package lockout

import (
	"context"
	"errors"
	"testing"
	"time"

	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
)

type fakeClearClient struct {
	resp    *authpb.ClearLockoutResponse
	err     error
	last    *authpb.ClearLockoutRequest
	lastCtx context.Context
}

func (f *fakeClearClient) ClearLockout(ctx context.Context, in *authpb.ClearLockoutRequest,
	_ ...grpc.CallOption) (*authpb.ClearLockoutResponse, error) {
	f.lastCtx = ctx
	f.last = in
	return f.resp, f.err
}

// ADMIN-26: 跨服务调用必须带单次超时，避免对端卡死拖住管理面请求。
func TestGRPCClearerAppliesPerCallTimeout(t *testing.T) {
	fake := &fakeClearClient{resp: &authpb.ClearLockoutResponse{Cleared: true}}
	if err := NewGRPCClearer(fake).Clear(context.Background(), "t1", "u1"); err != nil {
		t.Fatalf("clear lockout: %v", err)
	}
	deadline, ok := fake.lastCtx.Deadline()
	if !ok {
		t.Fatal("clear lockout call must carry a deadline")
	}
	if remaining := time.Until(deadline); remaining <= 4*time.Second || remaining > 5*time.Second {
		t.Fatalf("deadline remaining = %v, want within (4s, 5s]", remaining)
	}
	if fake.last.GetTenantId() != "t1" || fake.last.GetUserId() != "u1" {
		t.Fatalf("request = %+v", fake.last)
	}
}

func TestGRPCClearerFailsClosed(t *testing.T) {
	if err := NewGRPCClearer(nil).Clear(context.Background(), "t1", "u1"); err == nil {
		t.Fatal("nil client must fail")
	}
	if err := (&GRPCClearer{}).Clear(context.Background(), "t1", "u1"); err == nil {
		t.Fatal("nil receiver/client must fail")
	}
	notConfirmed := &fakeClearClient{resp: &authpb.ClearLockoutResponse{Cleared: false}}
	if err := NewGRPCClearer(notConfirmed).Clear(context.Background(), "t1", "u1"); err == nil {
		t.Fatal("unconfirmed clear must fail")
	}
	nilResp := &fakeClearClient{}
	if err := NewGRPCClearer(nilResp).Clear(context.Background(), "t1", "u1"); err == nil {
		t.Fatal("nil response must fail")
	}
	down := errors.New("transport down")
	if err := NewGRPCClearer(&fakeClearClient{err: down}).Clear(context.Background(), "t1", "u1"); !errors.Is(err, down) {
		t.Fatalf("transport error must propagate, got %v", err)
	}
}

package credentialrevocation

import (
	"context"
	"errors"
	"testing"
	"time"

	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/response"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
)

type fakeClient struct {
	resp    *authpb.RevokeUserTokensResponse
	err     error
	last    *authpb.RevokeUserTokensRequest
	lastCtx context.Context
}

func (f *fakeClient) RevokeUserTokens(ctx context.Context, in *authpb.RevokeUserTokensRequest,
	_ ...grpc.CallOption) (*authpb.RevokeUserTokensResponse, error) {
	f.last = in
	f.lastCtx = ctx
	return f.resp, f.err
}

func testScope() platformcred.Scope {
	return platformcred.Scope{TenantID: "t1", UserID: "u1", Reason: platformcred.ReasonDisabled}
}

// TestGRPCSinkRejectsFakeSuccess 是跨服务伪成功的删除测试。
func TestGRPCSinkRejectsFakeSuccess(t *testing.T) {
	fake := &fakeClient{resp: &authpb.RevokeUserTokensResponse{Revoked: false}}
	sink := NewGRPCSink(fake)
	err := sink.RevokeUser(context.Background(), testScope(), time.Hour)
	if !errors.Is(err, platformcred.ErrUnavailable) {
		t.Fatalf("Revoked:false,nil must be rejected, got %v", err)
	}
	fake.resp = nil
	if err := sink.RevokeUser(context.Background(), testScope(), time.Hour); !errors.Is(err, platformcred.ErrUnavailable) {
		t.Fatalf("nil response must be rejected, got %v", err)
	}
}

func TestGRPCSinkNilClientFailsClosed(t *testing.T) {
	sink := NewGRPCSink(nil)
	if err := sink.RevokeUser(context.Background(), testScope(), time.Hour); !errors.Is(err, platformcred.ErrUnavailable) {
		t.Fatalf("nil client must be unavailable, got %v", err)
	}
}

func TestGRPCSinkTransportErrorAndSuccess(t *testing.T) {
	down := errors.New("transport down")
	fake := &fakeClient{err: down}
	sink := NewGRPCSink(fake)
	if err := sink.RevokeUser(context.Background(), testScope(), time.Hour); !errors.Is(err, down) {
		t.Fatalf("transport error must propagate, got %v", err)
	}
	fake.err = nil
	fake.resp = &authpb.RevokeUserTokensResponse{Revoked: true}
	if err := sink.RevokeUser(context.Background(), testScope(), time.Hour); err != nil {
		t.Fatalf("confirmed revoke must succeed: %v", err)
	}
	if fake.last.GetTenantId() != "t1" || fake.last.GetUserId() != "u1" {
		t.Fatalf("request scope = %+v", fake.last)
	}
}

func TestGRPCSinkThroughModuleIsFailClosed(t *testing.T) {
	fake := &fakeClient{resp: &authpb.RevokeUserTokensResponse{Revoked: false}}
	svc := platformcred.New(NewGRPCSink(fake), nil, time.Hour)
	err := svc.Revoke(context.Background(), testScope())
	api, ok := err.(*response.APIError)
	if !ok || api.HTTPStatus != 503 || api.Code != response.CodeStateUnavailable {
		t.Fatalf("module must map to 503 API error, got %T: %v", err, err)
	}
}

// ADMIN-26: 跨服务撤销必须带单次超时，避免对端卡死拖住管理面请求。
func TestGRPCSinkRevokeUserAppliesPerCallTimeout(t *testing.T) {
	fake := &fakeClient{resp: &authpb.RevokeUserTokensResponse{Revoked: true}}
	if err := NewGRPCSink(fake).RevokeUser(context.Background(), testScope(), time.Hour); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	deadline, ok := fake.lastCtx.Deadline()
	if !ok {
		t.Fatal("revoke call must carry a deadline")
	}
	if remaining := time.Until(deadline); remaining <= 4*time.Second || remaining > 5*time.Second {
		t.Fatalf("deadline remaining = %v, want within (4s, 5s]", remaining)
	}
}

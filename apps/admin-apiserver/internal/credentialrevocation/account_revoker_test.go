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
	calls   int
}

func (f *fakeClient) RevokeUserTokens(ctx context.Context, in *authpb.RevokeUserTokensRequest,
	_ ...grpc.CallOption) (*authpb.RevokeUserTokensResponse, error) {
	f.calls++
	f.last = in
	f.lastCtx = ctx
	return f.resp, f.err
}

func accountScope() platformcred.Scope {
	return platformcred.Scope{
		TenantID: "t1", UserID: "u1",
		Target: platformcred.TargetAccount, Reason: platformcred.ReasonDisabled,
	}
}

func assertStateUnavailable(t *testing.T, err error) {
	t.Helper()
	var api *response.APIError
	if !errors.As(err, &api) || api.HTTPStatus != 503 || api.Code != response.CodeStateUnavailable {
		t.Fatalf("want 503 STATE_UNAVAILABLE API error, got %T: %v", err, err)
	}
}

// TestAccountRevokerRejectsUnsupportedTargets proves session / family / token
// targets never silently no-op over the account-only gRPC boundary (ADR-0006).
func TestAccountRevokerRejectsUnsupportedTargets(t *testing.T) {
	fake := &fakeClient{resp: &authpb.RevokeUserTokensResponse{Revoked: true}}
	rev := NewAccountRevoker(fake)

	for _, scope := range []platformcred.Scope{
		{TenantID: "t1", UserID: "u1", SessionID: "s1", Target: platformcred.TargetSession},
		{TenantID: "t1", UserID: "u1", FamilyID: "f1", Target: platformcred.TargetFamily},
		{TenantID: "t1", UserID: "u1", JTI: "j1", Target: platformcred.TargetToken},
		{TenantID: "t1", UserID: "u1"},
	} {
		err := rev.Revoke(context.Background(), scope)
		assertStateUnavailable(t, err)
		if !errors.Is(err, ErrUnsupportedTarget) {
			t.Fatalf("target %q: err = %v, want ErrUnsupportedTarget", scope.Target, err)
		}
	}
	if fake.calls != 0 {
		t.Fatalf("unsupported targets must not invoke gRPC, got %d calls", fake.calls)
	}
}

func TestAccountRevokerRejectsFakeSuccessAndNilClient(t *testing.T) {
	fake := &fakeClient{resp: &authpb.RevokeUserTokensResponse{Revoked: false}}
	rev := NewAccountRevoker(fake)
	assertStateUnavailable(t, rev.Revoke(context.Background(), accountScope()))

	fake.resp = nil
	assertStateUnavailable(t, rev.Revoke(context.Background(), accountScope()))

	assertStateUnavailable(t, NewAccountRevoker(nil).Revoke(context.Background(), accountScope()))
}

func TestAccountRevokerTransportErrorSuccessAndTimeout(t *testing.T) {
	down := errors.New("transport down")
	fake := &fakeClient{err: down}
	rev := NewAccountRevoker(fake)
	err := rev.Revoke(context.Background(), accountScope())
	assertStateUnavailable(t, err)
	if !errors.Is(err, down) {
		t.Fatalf("transport error must be preserved as cause, got %v", err)
	}

	fake.err = nil
	fake.resp = &authpb.RevokeUserTokensResponse{Revoked: true}
	if err := rev.Revoke(context.Background(), accountScope()); err != nil {
		t.Fatalf("confirmed revoke must succeed: %v", err)
	}
	if fake.last.GetTenantId() != "t1" || fake.last.GetUserId() != "u1" {
		t.Fatalf("request scope = %+v", fake.last)
	}
	deadline, ok := fake.lastCtx.Deadline()
	if !ok {
		t.Fatal("revoke call must carry a per-call timeout (ADMIN-26)")
	}
	if remaining := time.Until(deadline); remaining <= 4*time.Second || remaining > 5*time.Second {
		t.Fatalf("deadline remaining = %v, want within (4s, 5s]", remaining)
	}
}

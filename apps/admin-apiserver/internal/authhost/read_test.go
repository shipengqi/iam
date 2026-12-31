package authhost

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/response"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
)

type lockoutClient struct {
	Client
	result  *authpb.GetUserLockoutsResponse
	err     error
	ctx     context.Context
	request *authpb.GetUserLockoutsRequest
	calls   int
}

func (c *lockoutClient) GetUserLockouts(ctx context.Context, req *authpb.GetUserLockoutsRequest, _ ...grpc.CallOption) (*authpb.GetUserLockoutsResponse, error) {
	c.ctx, c.request = ctx, req
	c.calls++
	return c.result, c.err
}

func TestReadLockoutsUsesOneBoundedBatch(t *testing.T) {
	at := time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC)
	client := &lockoutClient{result: &authpb.GetUserLockoutsResponse{States: map[string]*authpb.UserLockout{
		"locked": {LockedUntilUnix: at.Unix()}, "unlocked": {},
	}}}
	states, err := New(client).Read(context.Background(), "tenant", []string{"locked", "unlocked"})
	if err != nil {
		t.Fatal(err)
	}
	if client.calls != 1 || client.request.TenantId != "tenant" || len(client.request.UserIds) != 2 {
		t.Fatalf("wrong batch request: %+v, calls=%d", client.request, client.calls)
	}
	if states["locked"] == nil || !states["locked"].Equal(at) || states["locked"].Location() != time.UTC {
		t.Fatalf("wrong authoritative lock: %v", states["locked"])
	}
	if value, ok := states["unlocked"]; !ok || value != nil {
		t.Fatalf("wrong unlocked state: %v", states)
	}
	deadline, ok := client.ctx.Deadline()
	if !ok || time.Until(deadline) <= 4*time.Second || time.Until(deadline) > 5*time.Second {
		t.Fatalf("RPC must carry a five-second deadline: %v", deadline)
	}
}

func TestReadLockoutsRejectsIncompleteOrUnavailableState(t *testing.T) {
	for _, client := range []Client{
		nil,
		&lockoutClient{},
		&lockoutClient{err: errors.New("backend-secret")},
		&lockoutClient{result: &authpb.GetUserLockoutsResponse{}},
		&lockoutClient{result: &authpb.GetUserLockoutsResponse{States: map[string]*authpb.UserLockout{"locked": {}}}},
		&lockoutClient{result: &authpb.GetUserLockoutsResponse{States: map[string]*authpb.UserLockout{"locked": {}, "unlocked": nil}}},
	} {
		states, err := New(client).Read(context.Background(), "tenant", []string{"locked", "unlocked"})
		var apiErr *response.APIError
		if states != nil || !errors.As(err, &apiErr) || apiErr.Code != response.CodeStateUnavailable || apiErr.HTTPStatus != 503 {
			t.Fatalf("unknown state must return 503 without partial results: %v, %v", states, err)
		}
	}
}

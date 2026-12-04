package lockout

import (
	"context"
	"github.com/iam-platform/iam/packages/go/platform/response"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
	"time"
)

type readClient interface {
	GetUserLockouts(context.Context, *authpb.GetUserLockoutsRequest, ...grpc.CallOption) (*authpb.GetUserLockoutsResponse, error)
}
type GRPCReader struct{ client readClient }

func NewGRPCReader(client readClient) *GRPCReader { return &GRPCReader{client: client} }
func (r *GRPCReader) Read(ctx context.Context, tenantID string, ids []string) (map[string]*time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	unavailable := func() (map[string]*time.Time, error) {
		return nil, response.NewAPIError(response.CodeStateUnavailable, "lockout state unavailable", nil)
	}
	if r.client == nil {
		return unavailable()
	}
	resp, err := r.client.GetUserLockouts(ctx, &authpb.GetUserLockoutsRequest{TenantId: tenantID, UserIds: ids})
	if err != nil || resp == nil {
		return unavailable()
	}
	out := make(map[string]*time.Time, len(ids))
	for _, id := range ids {
		state, ok := resp.States[id]
		if !ok || state == nil {
			return unavailable()
		}
		out[id] = nil
		if state.LockedUntilUnix > 0 {
			until := time.Unix(state.LockedUntilUnix, 0).UTC()
			out[id] = &until
		}
	}
	return out, nil
}

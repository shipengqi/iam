package grpcserver_test

import (
	"context"
	"net"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/grpcserver"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/packages/go/platform/response"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

// fakeRoleSnapshot 是可编程的角色快照替身，记录调用次数与最近参数。
type fakeRoleSnapshot struct {
	roles map[string][]string
	err   error
	calls int
	lastT string
	lastU string
}

func (f *fakeRoleSnapshot) RolesFor(_ context.Context, tenantID, userID string) ([]string, error) {
	f.calls++
	f.lastT, f.lastU = tenantID, userID
	if f.err != nil {
		return nil, f.err
	}
	return f.roles[userID], nil
}

// newClientWithRoles 在 newClient 基础上注入角色快照。
func newClientWithRoles(t *testing.T, states grpcserver.StateReader, snap grpcserver.RoleSnapshot) authpb.AuthServiceClient {
	t.Helper()
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1", Roles: []string{"stale_admin"}}}
	listener := bufconn.Listen(1024 * 1024)
	srv := grpc.NewServer()
	server := grpcserver.NewServer(verifier, nil, states, admittedStub(7))
	server.SetRoleSnapshot(snap)
	authpb.RegisterAuthServiceServer(srv, server)
	go func() { _ = srv.Serve(listener) }()
	t.Cleanup(func() { srv.Stop(); _ = listener.Close() })

	conn, err := grpc.NewClient("passthrough:///bufconn",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return authpb.NewAuthServiceClient(conn)
}

// TestValidateTokenUsesRoleSnapshot 证明注入快照后角色来自快照，
// StateReader.RolesForUser 不再被触达（DB 直读只保留用户启用状态）。
func TestValidateTokenUsesRoleSnapshot(t *testing.T) {
	states := &fakeStates{
		active: map[string]bool{"u1": true},
		roles:  []string{"db_role"}, // 若被读到说明未切到快照
	}
	snap := &fakeRoleSnapshot{roles: map[string][]string{"u1": {"snapshot_admin"}}}
	client := newClientWithRoles(t, states, snap)

	resp, err := client.ValidateToken(context.Background(), &authpb.ValidateTokenRequest{TenantId: "t1", Token: "jwt"})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.GetValid() {
		t.Fatalf("response invalid: %+v", resp)
	}
	if len(resp.GetRoles()) != 1 || resp.GetRoles()[0] != "snapshot_admin" {
		t.Fatalf("roles = %v, want snapshot_admin", resp.GetRoles())
	}
	if states.rolesCalls != 0 {
		t.Fatalf("StateReader.RolesForUser called %d times, want 0 after snapshot injection", states.rolesCalls)
	}
	if snap.calls != 1 || snap.lastT != "t1" || snap.lastU != "u1" {
		t.Fatalf("snapshot calls = %d last=%s/%s", snap.calls, snap.lastT, snap.lastU)
	}
}

// TestValidateTokenSnapshotFailClosed 快照加载失败时返回 STATE_UNAVAILABLE，
// 绝不降级用 token 里的旧角色（stale_admin）放行。
func TestValidateTokenSnapshotFailClosed(t *testing.T) {
	states := &fakeStates{active: map[string]bool{"u1": true}}
	snap := &fakeRoleSnapshot{err: &response.APIError{Code: response.CodeStateUnavailable}}
	client := newClientWithRoles(t, states, snap)

	resp, err := client.ValidateToken(context.Background(), &authpb.ValidateTokenRequest{TenantId: "t1", Token: "jwt"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetValid() {
		t.Fatalf("snapshot failure must fail closed, got %+v", resp)
	}
	if resp.GetErrorCode() != grpcserver.CodeStateUnavailable {
		t.Fatalf("error_code = %q, want %q", resp.GetErrorCode(), grpcserver.CodeStateUnavailable)
	}
	if len(resp.GetRoles()) != 0 {
		t.Fatalf("must not fall back to token roles, got %v", resp.GetRoles())
	}
}

// TestValidateTokenDisabledUserStillFromDB 用户停用判定仍走 StateReader 的 DB 直读，
// 不因角色内存化退化——这是「停用立即生效」的核心保证。
func TestValidateTokenDisabledUserStillFromDB(t *testing.T) {
	states := &fakeStates{active: map[string]bool{"u1": false}}
	snap := &fakeRoleSnapshot{roles: map[string][]string{"u1": {"admin"}}}
	client := newClientWithRoles(t, states, snap)

	resp, err := client.ValidateToken(context.Background(), &authpb.ValidateTokenRequest{TenantId: "t1", Token: "jwt"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetValid() || resp.GetErrorCode() != grpcserver.CodeUserDisabled {
		t.Fatalf("disabled user must be rejected from DB state: %+v", resp)
	}
	if snap.calls != 0 {
		t.Fatalf("disabled user must not consult role snapshot, calls = %d", snap.calls)
	}
}

package grpcserver_test

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/grpcserver"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

type fakeVerifier struct {
	claims oidc.TokenClaims
	err    error
}

func (f fakeVerifier) VerifyToken(context.Context, string) (oidc.TokenClaims, error) {
	return f.claims, f.err
}

type fakeStates struct {
	active  map[string]bool
	roles   []string
	version int64
	err     error
}

func (f *fakeStates) UserActive(_ context.Context, _, userID string) (bool, error) {
	if f.err != nil {
		return false, f.err
	}
	return f.active[userID], nil
}

func (f *fakeStates) UsersActive(_ context.Context, _ string, ids []string) (map[string]bool, error) {
	out := map[string]bool{}
	for _, id := range ids {
		out[id] = f.active[id]
	}
	return out, f.err
}

func (f *fakeStates) RolesForUser(context.Context, string, string) ([]string, error) {
	return f.roles, f.err
}

func (f *fakeStates) PolicyVersion(context.Context, string) (int64, error) {
	return f.version, f.err
}

type fakeSessions struct {
	sessions map[string]*sso.Session
	err      error
}

func (f *fakeSessions) Get(_ context.Context, tenantID, sessionID string) (*sso.Session, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.sessions[tenantID+":"+sessionID], nil
}

func newClient(t *testing.T, verifier grpcserver.TokenVerifier, sessions grpcserver.SessionStore, states grpcserver.StateReader, revocations ...oidc.RevocationStore) authpb.AuthServiceClient {
	t.Helper()
	listener := bufconn.Listen(1024 * 1024)
	srv := grpc.NewServer()
	authpb.RegisterAuthServiceServer(srv, grpcserver.NewServer(verifier, sessions, states, revocations...))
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

// newClientWithAdmission 与 newClient 保持相同装配，额外注入准入 seam。
func newClientWithAdmission(t *testing.T, verifier grpcserver.TokenVerifier, states grpcserver.StateReader, admission tenantadmission.TenantAdmission) authpb.AuthServiceClient {
	t.Helper()
	listener := bufconn.Listen(1024 * 1024)
	srv := grpc.NewServer()
	impl := grpcserver.NewServer(verifier, nil, states)
	impl.SetAdmission(admission)
	authpb.RegisterAuthServiceServer(srv, impl)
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

// TestValidateTokenRejectsCrossRegionTenant 证明 gRPC 入口只通过 GRPCCodeFor 映射错误。
func TestValidateTokenRejectsCrossRegionTenant(t *testing.T) {
	states := &fakeStates{active: map[string]bool{"u1": true}, version: 1}
	stub := tenantadmission.NewStubAdmission()
	stub.SetErr(tenantadmission.RegionDenial())
	client := newClientWithAdmission(t,
		fakeVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1"}}, states, stub)

	resp, err := client.ValidateToken(context.Background(), &authpb.ValidateTokenRequest{TenantId: "t1", Token: "jwt"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetValid() || resp.GetErrorCode() != grpcserver.CodeTenantRegionMismatch {
		t.Fatalf("cross-region response = %+v", resp)
	}
	if stub.CallCount() != 1 {
		t.Fatalf("admission calls = %d, want 1", stub.CallCount())
	}
}

// TestValidateTokenRejectsUnavailableTenant 状态不可用时同样拒绝，不查权威状态。
func TestValidateTokenRejectsUnavailableTenant(t *testing.T) {
	states := &fakeStates{active: map[string]bool{"u1": true}, version: 1}
	stub := tenantadmission.NewStubAdmission()
	stub.SetErr(tenantadmission.UnavailableDenial())
	client := newClientWithAdmission(t,
		fakeVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1"}}, states, stub)

	resp, err := client.ValidateToken(context.Background(), &authpb.ValidateTokenRequest{TenantId: "t1", Token: "jwt"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetValid() || resp.GetErrorCode() != grpcserver.CodeStateUnavailable {
		t.Fatalf("unavailable response = %+v", resp)
	}
}

func TestValidateTokenUsesAuthoritativeState(t *testing.T) {
	verifier := fakeVerifier{claims: oidc.TokenClaims{
		Subject: "u1", TenantID: "t1", Roles: []string{"stale_admin"}, PolicyVersion: 1,
	}}
	states := &fakeStates{
		active:  map[string]bool{"u1": true},
		roles:   []string{"tenant_admin"},
		version: 7,
	}
	client := newClient(t, verifier, nil, states)

	resp, err := client.ValidateToken(context.Background(), &authpb.ValidateTokenRequest{TenantId: "t1", Token: "jwt"})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.GetValid() || resp.GetUserId() != "u1" || resp.GetTenantId() != "t1" {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if len(resp.GetRoles()) != 1 || resp.GetRoles()[0] != "tenant_admin" {
		t.Fatalf("roles must come from DB, got %v", resp.GetRoles())
	}
	if resp.GetPolicyVersion() != 7 {
		t.Fatalf("policy_version = %d, want 7", resp.GetPolicyVersion())
	}
}

func TestValidateTokenRejectsDisabledUserAndMismatch(t *testing.T) {
	states := &fakeStates{active: map[string]bool{"u1": false}, version: 1}
	client := newClient(t, fakeVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1"}}, nil, states)

	resp, err := client.ValidateToken(context.Background(), &authpb.ValidateTokenRequest{TenantId: "t1", Token: "jwt"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetValid() || resp.GetErrorCode() != grpcserver.CodeUserDisabled {
		t.Fatalf("disabled user response = %+v", resp)
	}

	states.active["u1"] = true
	resp, err = client.ValidateToken(context.Background(), &authpb.ValidateTokenRequest{TenantId: "t2", Token: "jwt"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetValid() || resp.GetErrorCode() != grpcserver.CodeTenantMismatch {
		t.Fatalf("tenant mismatch response = %+v", resp)
	}
}

func TestValidateTokenMapsExpiredError(t *testing.T) {
	client := newClient(t, fakeVerifier{err: errors.New("oidc: token expired")}, nil, nil)
	resp, err := client.ValidateToken(context.Background(), &authpb.ValidateTokenRequest{TenantId: "t1", Token: "jwt"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetValid() || resp.GetErrorCode() != grpcserver.CodeTokenExpired {
		t.Fatalf("expired response = %+v", resp)
	}
}

func TestValidateTokenMapsRevokedError(t *testing.T) {
	client := newClient(t, fakeVerifier{err: oidc.ErrTokenRevoked}, nil, nil)
	resp, err := client.ValidateToken(context.Background(), &authpb.ValidateTokenRequest{TenantId: "t1", Token: "jwt"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetValid() || resp.GetErrorCode() != grpcserver.CodeTokenRevoked {
		t.Fatalf("revoked response = %+v", resp)
	}
}

func TestRevokeUserTokens(t *testing.T) {
	store := oidc.NewMemoryRevocationStore()
	client := newClient(t, fakeVerifier{}, nil, nil, store)
	ctx := context.Background()

	resp, err := client.RevokeUserTokens(ctx, &authpb.RevokeUserTokensRequest{TenantId: "t1", UserId: "u1"})
	if err != nil || !resp.GetRevoked() {
		t.Fatalf("revoke response = %+v, err = %v", resp, err)
	}
	// 撤销时间点之前的 token 被拒绝，之后的 token 仍可用。
	revoked, err := store.IsRevoked(ctx, oidc.TokenClaims{TenantID: "t1", Subject: "u1", IssuedAt: time.Now().Add(-time.Minute).Unix()})
	if err != nil || !revoked {
		t.Fatalf("old token revoked = %v, err = %v", revoked, err)
	}
	revoked, err = store.IsRevoked(ctx, oidc.TokenClaims{TenantID: "t1", Subject: "u1", IssuedAt: time.Now().Add(time.Minute).Unix()})
	if err != nil || revoked {
		t.Fatalf("future token revoked = %v, err = %v", revoked, err)
	}

	_, err = client.RevokeUserTokens(ctx, &authpb.RevokeUserTokensRequest{TenantId: "t1"})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("missing user id should be InvalidArgument, got %v", err)
	}
}

// TestRevokeUserTokensFailureReturnsUnavailable 证明服务端不再返回伪成功。
func TestRevokeUserTokensFailureReturnsUnavailable(t *testing.T) {
	client := newClient(t, fakeVerifier{}, nil, nil, failingRevocationStore{})
	_, err := client.RevokeUserTokens(context.Background(), &authpb.RevokeUserTokensRequest{TenantId: "t1", UserId: "u1"})
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("revocation failure must be Unavailable, got %v", err)
	}
}

type failingRevocationStore struct{}

func (failingRevocationStore) IsRevoked(context.Context, oidc.TokenClaims) (bool, error) {
	return false, nil
}
func (failingRevocationStore) RevokeJTI(context.Context, string, time.Duration) error {
	return errors.New("redis down")
}
func (failingRevocationStore) RevokeSession(context.Context, string, string, time.Duration) error {
	return errors.New("redis down")
}
func (failingRevocationStore) RevokeUser(context.Context, string, string, time.Duration) error {
	return errors.New("redis down")
}

func TestGetSessionAndCheckUsers(t *testing.T) {
	sessions := &fakeSessions{sessions: map[string]*sso.Session{
		"t1:s1": {ID: "s1", TenantID: "t1", UserID: "u1", ExpiresAt: time.Now().Add(time.Hour)},
	}}
	states := &fakeStates{active: map[string]bool{"u1": true, "u2": false}}
	client := newClient(t, fakeVerifier{}, sessions, states)

	sess, err := client.GetSession(context.Background(), &authpb.GetSessionRequest{TenantId: "t1", SessionId: "s1"})
	if err != nil || !sess.GetActive() || sess.GetUserId() != "u1" {
		t.Fatalf("get session response = %+v, err = %v", sess, err)
	}
	sess, err = client.GetSession(context.Background(), &authpb.GetSessionRequest{TenantId: "t1", SessionId: "missing"})
	if err != nil || sess.GetActive() {
		t.Fatalf("missing session response = %+v, err = %v", sess, err)
	}

	checked, err := client.CheckUsers(context.Background(), &authpb.CheckUsersRequest{
		TenantId: "t1", UserIds: []string{"u1", "u2", "u3"},
	})
	if err != nil {
		t.Fatal(err)
	}
	active := checked.GetActive()
	if !active["u1"] || active["u2"] || active["u3"] {
		t.Fatalf("check users response = %v", active)
	}
}

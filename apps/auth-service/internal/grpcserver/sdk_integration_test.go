package grpcserver_test

import (
	"context"
	"net"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/grpcserver"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"github.com/iam-platform/iam/packages/go/sdk"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

// TestSDKAuthorizerAgainstRealServer 证明 SDK 的 Authorizer 客户端能调通真实的
// auth-service gRPC server：token 身份、策略判定、角色回传全链路。
// 这是 P0-2「其他 app 经 auth-service 鉴权」的端到端契约验证。
func TestSDKAuthorizerAgainstRealServer(t *testing.T) {
	listener := bufconn.Listen(1024 * 1024)
	srv := grpc.NewServer()
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "u_sdk", TenantID: "t_sdk", Audience: oidc.AdminAudience}}
	states := &fakeStates{active: map[string]bool{"u_sdk": true}}
	checker := &fakePolicyChecker{allow: true, roles: []string{"viewer"}}
	server := newTestServer(grpcserver.ServerDeps{Verifier: verifier, States: states, Admission: admittedStub(9), Policies: checker})
	authpb.RegisterAuthServiceServer(srv, server)
	go func() { _ = srv.Serve(listener) }()
	t.Cleanup(func() { srv.Stop(); _ = listener.Close() })

	rawConn, err := grpc.NewClient("passthrough:///bufconn",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rawConn.Close() })

	authorizer := sdk.NewAuthorizerFromClient(authpb.NewAuthServiceClient(rawConn), 0)
	decision, err := authorizer.Authorize(context.Background(), "jwt", "/api/v1/orders/:id", "GET",
		sdk.WithOrgID("org1"), sdk.WithAttrs(map[string]string{"env.remote_ip": "1.2.3.4"}))
	if err != nil {
		t.Fatal(err)
	}
	if !decision.Allowed || decision.UserID != "u_sdk" || decision.TenantID != "t_sdk" {
		t.Fatalf("sdk decision = %+v", decision)
	}
	if len(decision.Roles) != 1 || decision.Roles[0] != "viewer" || decision.ErrorCode != "" {
		t.Fatalf("sdk roles/error = %v / %q", decision.Roles, decision.ErrorCode)
	}
	if checker.gotSubject != "u_sdk" || checker.gotOrg != "org1" || checker.gotAttrs["env.remote_ip"] != "1.2.3.4" {
		t.Fatalf("server received = %s/%s/%v", checker.gotSubject, checker.gotOrg, checker.gotAttrs)
	}
}

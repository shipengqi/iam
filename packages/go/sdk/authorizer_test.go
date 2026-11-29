package sdk_test

import (
	"context"
	"errors"
	"testing"

	authpb "github.com/iam-platform/iam/packages/go/proto"
	"github.com/iam-platform/iam/packages/go/sdk"
	"google.golang.org/grpc"
)

type recordingAuthClient struct {
	authorizeReq  *authpb.AuthorizeRequest
	authorizeResp *authpb.AuthorizeResponse
	validateResp  *authpb.ValidateTokenResponse
	err           error
}

func (f *recordingAuthClient) Authorize(_ context.Context, in *authpb.AuthorizeRequest, _ ...grpc.CallOption) (*authpb.AuthorizeResponse, error) {
	f.authorizeReq = in
	return f.authorizeResp, f.err
}

func (f *recordingAuthClient) ValidateToken(context.Context, *authpb.ValidateTokenRequest, ...grpc.CallOption) (*authpb.ValidateTokenResponse, error) {
	return f.validateResp, f.err
}

// TestAuthorizerSendsTokenAndRoute 证明业务 app 调用只传 token + 资源模板 + action，
// 没有 user_id 参数可伪造；org/attrs 由 option 传入。
func TestAuthorizerSendsTokenAndRoute(t *testing.T) {
	client := &recordingAuthClient{authorizeResp: &authpb.AuthorizeResponse{
		Allowed: true, UserId: "u_from_token", TenantId: "t1", Roles: []string{"viewer"},
	}}
	a := sdk.NewAuthorizerFromClient(client, 0)

	d, err := a.Authorize(context.Background(), "jwt", "/api/v1/orders/:id", "GET",
		sdk.WithOrgID("org1"), sdk.WithAttrs(map[string]string{"env.remote_ip": "1.2.3.4", "user.id": "spoofed"}))
	if err != nil {
		t.Fatal(err)
	}
	if !d.Allowed || d.UserID != "u_from_token" || len(d.Roles) != 1 {
		t.Fatalf("decision = %+v", d)
	}
	req := client.authorizeReq
	if req.GetToken() != "jwt" || req.GetResource() != "/api/v1/orders/:id" || req.GetAction() != "GET" {
		t.Fatalf("authorize req = %+v", req)
	}
	if req.GetOrgId() != "org1" || req.GetAttrs()["env.remote_ip"] != "1.2.3.4" {
		t.Fatalf("attrs/org = %+v", req)
	}
	// 内置属性虽然传入，但由 auth-service 强制覆盖；SDK 只做透传，不声称可信。
	if req.GetAttrs()["user.id"] != "spoofed" {
		t.Fatal("SDK must pass through attrs (server enforces builtin overrides)")
	}
}

// TestAuthorizerValidationError 缺参数时不发 RPC，返回 VALIDATION_ERROR。
func TestAuthorizerValidationError(t *testing.T) {
	client := &recordingAuthClient{}
	a := sdk.NewAuthorizerFromClient(client, 0)
	d, err := a.Authorize(context.Background(), "", "/r", "get")
	if err != nil || d.ErrorCode != "VALIDATION_ERROR" {
		t.Fatalf("decision = %+v / %v", d, err)
	}
	if client.authorizeReq != nil {
		t.Fatal("must not call RPC on validation error")
	}
}

// TestAuthorizerPolicyDenyIsCleanFalse 策略拒绝是正常结果（false + 空 error_code）。
func TestAuthorizerPolicyDenyIsCleanFalse(t *testing.T) {
	client := &recordingAuthClient{authorizeResp: &authpb.AuthorizeResponse{Allowed: false}}
	a := sdk.NewAuthorizerFromClient(client, 0)
	d, err := a.Authorize(context.Background(), "jwt", "/r", "get")
	if err != nil || d.Allowed || d.ErrorCode != "" {
		t.Fatalf("policy deny = %+v / %v", d, err)
	}
}

// TestAuthorizerRPCError 传输错误必须显式返回，绝不降级放行。
func TestAuthorizerRPCError(t *testing.T) {
	client := &recordingAuthClient{err: errors.New("connection refused")}
	a := sdk.NewAuthorizerFromClient(client, 0)
	_, err := a.Authorize(context.Background(), "jwt", "/r", "get")
	if err == nil {
		t.Fatal("transport error must be returned (caller decides fail-closed)")
	}
}

// TestNewAuthorizerRequiresAddr 缺地址时构造失败。
func TestNewAuthorizerRequiresAddr(t *testing.T) {
	if _, err := sdk.NewAuthorizer(context.Background(), sdk.AuthorizerConfig{}); err == nil {
		t.Fatal("empty addr must fail")
	}
}

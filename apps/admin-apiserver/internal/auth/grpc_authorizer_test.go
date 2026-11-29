package auth_test

import (
	"context"
	"errors"
	"testing"

	internalauth "github.com/iam-platform/iam/apps/admin-apiserver/internal/auth"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
)

type recordingAuthorizeClient struct {
	req  *authpb.AuthorizeRequest
	resp *authpb.AuthorizeResponse
	err  error
}

func (c *recordingAuthorizeClient) Authorize(_ context.Context, in *authpb.AuthorizeRequest,
	_ ...grpc.CallOption) (*authpb.AuthorizeResponse, error) {
	c.req = in
	return c.resp, c.err
}

// 补齐 AuthServiceClient 其余方法（本测试不用）。
func (c *recordingAuthorizeClient) ValidateToken(context.Context, *authpb.ValidateTokenRequest, ...grpc.CallOption) (*authpb.ValidateTokenResponse, error) {
	return nil, nil
}
func (c *recordingAuthorizeClient) GetSession(context.Context, *authpb.GetSessionRequest, ...grpc.CallOption) (*authpb.GetSessionResponse, error) {
	return nil, nil
}
func (c *recordingAuthorizeClient) CheckUsers(context.Context, *authpb.CheckUsersRequest, ...grpc.CallOption) (*authpb.CheckUsersResponse, error) {
	return nil, nil
}
func (c *recordingAuthorizeClient) RevokeUserTokens(context.Context, *authpb.RevokeUserTokensRequest, ...grpc.CallOption) (*authpb.RevokeUserTokensResponse, error) {
	return nil, nil
}
func (c *recordingAuthorizeClient) ClearLockout(context.Context, *authpb.ClearLockoutRequest, ...grpc.CallOption) (*authpb.ClearLockoutResponse, error) {
	return nil, nil
}

func TestGRPCAuthorizerSendsTokenAndAttrs(t *testing.T) {
	client := &recordingAuthorizeClient{resp: &authpb.AuthorizeResponse{Allowed: true}}
	authorizer := internalauth.NewGRPCAuthorizer(client)
	ctx := internalauth.WithToken(context.Background(), "signed-jwt")

	allowed, err := authorizer.CheckWithAttributes(ctx, "t1", "spoofed_uid", "org1",
		"/api/v1/orgs/:id", "GET", map[string]any{
			"env.remote_ip": "1.2.3.4",
			"headers":       map[string]any{"authorization": "Bearer signed-jwt"},
		})
	if err != nil || !allowed {
		t.Fatalf("check = %v, err = %v", allowed, err)
	}
	if client.req == nil {
		t.Fatal("Authorize was not called")
	}
	if client.req.GetToken() != "signed-jwt" {
		t.Fatalf("token = %q, want signed-jwt", client.req.GetToken())
	}
	if client.req.GetTenantId() != "t1" || client.req.GetOrgId() != "org1" {
		t.Fatalf("tenant/org = %q/%q", client.req.GetTenantId(), client.req.GetOrgId())
	}
	if client.req.GetResource() != "/api/v1/orgs/:id" || client.req.GetAction() != "get" {
		t.Fatalf("resource/action = %q/%q", client.req.GetResource(), client.req.GetAction())
	}
	if client.req.GetAttrs()["env.remote_ip"] != "1.2.3.4" ||
		client.req.GetAttrs()["headers.authorization"] != "Bearer signed-jwt" {
		t.Fatalf("attrs = %v", client.req.GetAttrs())
	}
	// 关键：调用方传的 subject 不进请求（proto 无 user_id 字段）。
	if _, exists := client.req.GetAttrs()["user.id"]; exists {
		t.Fatal("caller must not inject user.id")
	}
}

func TestGRPCAuthorizerFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name string
		ctx  context.Context
		resp *authpb.AuthorizeResponse
		err  error
	}{
		{"no token", context.Background(), &authpb.AuthorizeResponse{Allowed: true}, nil},
		{"rpc error", internalauth.WithToken(context.Background(), "jwt"), nil, errors.New("connection refused")},
		{"auth denial", internalauth.WithToken(context.Background(), "jwt"), &authpb.AuthorizeResponse{ErrorCode: "TOKEN_EXPIRED"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &recordingAuthorizeClient{resp: tc.resp, err: tc.err}
			authorizer := internalauth.NewGRPCAuthorizer(client)
			allowed, err := authorizer.CheckWithAttributes(tc.ctx, "t1", "u1", "", "/r", "get", nil)
			if allowed || err == nil {
				t.Fatalf("must fail closed, got %v / %v", allowed, err)
			}
		})
	}
}

// TestGRPCAuthorizerPolicyDenyIsCleanFalse 策略拒绝是正常结果（false, nil），
// 由 rbac_middleware 转成 403；不能被当成系统错误（那会变成 503）。
func TestGRPCAuthorizerPolicyDenyIsCleanFalse(t *testing.T) {
	client := &recordingAuthorizeClient{resp: &authpb.AuthorizeResponse{Allowed: false}}
	authorizer := internalauth.NewGRPCAuthorizer(client)
	allowed, err := authorizer.CheckWithAttributes(
		internalauth.WithToken(context.Background(), "jwt"), "t1", "u1", "", "/r", "get", nil)
	if allowed || err != nil {
		t.Fatalf("policy deny must be clean false, got %v / %v", allowed, err)
	}
}

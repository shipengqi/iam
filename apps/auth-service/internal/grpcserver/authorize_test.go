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

type fakePolicyChecker struct {
	allow bool
	err   error
	// 记录判定入参，用于断言身份来自 token 而非调用方声称。
	gotTenant, gotSubject, gotOrg, gotResource, gotAction string
	gotAttrs                                              map[string]any
	calls                                                 int
	roles                                                 []string
	rolesErr                                              error
	rolesCalls                                            int
}

func (f *fakePolicyChecker) Check(_ context.Context, tenantID, subject, orgID, resource, action string, attrs map[string]any) (bool, error) {
	f.calls++
	f.gotTenant, f.gotSubject, f.gotOrg = tenantID, subject, orgID
	f.gotResource, f.gotAction, f.gotAttrs = resource, action, attrs
	return f.allow, f.err
}

func (f *fakePolicyChecker) RolesFor(context.Context, string, string) ([]string, error) {
	f.rolesCalls++
	return f.roles, f.rolesErr
}

func (f *fakePolicyChecker) Invalidate(string) {}

func newAuthorizeClient(t *testing.T, verifier grpcserver.TokenVerifier, states grpcserver.StateReader,
	checker grpcserver.PolicyChecker) authpb.AuthServiceClient {
	t.Helper()
	listener := bufconn.Listen(1024 * 1024)
	srv := grpc.NewServer()
	server := grpcserver.NewServer(verifier, nil, states, admittedStub(7))
	server.SetPolicyChecker(checker)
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

func authorizeReq() *authpb.AuthorizeRequest {
	return &authpb.AuthorizeRequest{
		Token: "jwt", TenantId: "t1", Resource: "/api/v1/orgs/:id", Action: "GET",
		OrgId: "org-1", Attrs: map[string]string{"env.remote_ip": "1.2.3.4"},
	}
}

// TestAuthorizeUsesTokenIdentity 证明 subject/tenant 来自 token，
// 请求里没有 user_id 字段可伪造；策略判定收到的身份就是 claims.Subject。
func TestAuthorizeUsesTokenIdentity(t *testing.T) {
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "u_from_token", TenantID: "t1", Roles: []string{"token_stale_role"}}}
	// token 里的角色是陈旧值；响应必须带回策略快照的权威角色，绝不合并 token 旧值。
	states := &fakeStates{active: map[string]bool{"u_from_token": true}}
	checker := &fakePolicyChecker{allow: true, roles: []string{"db_authoritative_role"}}
	client := newAuthorizeClient(t, verifier, states, checker)

	resp, err := client.Authorize(context.Background(), authorizeReq())
	if err != nil {
		t.Fatal(err)
	}
	if !resp.GetAllowed() || resp.GetUserId() != "u_from_token" || resp.GetTenantId() != "t1" {
		t.Fatalf("response = %+v", resp)
	}
	if checker.gotSubject != "u_from_token" || checker.gotTenant != "t1" {
		t.Fatalf("checker identity = %s/%s, want token identity", checker.gotTenant, checker.gotSubject)
	}
	if checker.gotOrg != "org-1" || checker.gotResource != "/api/v1/orgs/:id" || checker.gotAction != "get" {
		t.Fatalf("checker params = %q/%q/%q", checker.gotOrg, checker.gotResource, checker.gotAction)
	}
	if checker.gotAttrs["env.remote_ip"] != "1.2.3.4" {
		t.Fatalf("attrs = %v", checker.gotAttrs)
	}
	// 一跳合并：角色随鉴权响应带回且来自 DB，不合并 token 里的陈旧角色。
	if checker.rolesCalls != 1 || len(resp.GetRoles()) != 1 || resp.GetRoles()[0] != "db_authoritative_role" {
		t.Fatalf("roles = %v (snapshot calls = %d), want [db_authoritative_role] read once from snapshot", resp.GetRoles(), checker.rolesCalls)
	}
}

// TestAuthorizeSuperadminBypassesPolicy 平台级 superadmin 直接放行，
// 不依赖策略快照（引导阶段策略表可为空），角色仍从 DB 直读。
func TestAuthorizeSuperadminBypassesPolicy(t *testing.T) {
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "u_admin", TenantID: "t1"}}
	states := &fakeStates{active: map[string]bool{"u_admin": true}}
	checker := &fakePolicyChecker{roles: []string{"tenant_admin", "superadmin"}}
	client := newAuthorizeClient(t, verifier, states, checker)

	resp, err := client.Authorize(context.Background(), authorizeReq())
	if err != nil {
		t.Fatal(err)
	}
	if !resp.GetAllowed() || resp.GetErrorCode() != "" {
		t.Fatalf("superadmin response = %+v, want clean allow", resp)
	}
	if len(resp.GetRoles()) != 2 || checker.rolesCalls != 1 {
		t.Fatalf("roles = %v (calls = %d), want roles read once from snapshot", resp.GetRoles(), checker.rolesCalls)
	}
}

// TestAuthorizeRolesErrorFailClosed 角色查询失败返回 503，不降级为空角色放行。
func TestAuthorizeRolesErrorFailClosed(t *testing.T) {
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1"}}
	states := &fakeStates{active: map[string]bool{"u1": true}}
	checker := &fakePolicyChecker{allow: true, rolesErr: &response.APIError{Code: response.CodeStateUnavailable}}
	client := newAuthorizeClient(t, verifier, states, checker)

	resp, err := client.Authorize(context.Background(), authorizeReq())
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetAllowed() || resp.GetErrorCode() != grpcserver.CodeStateUnavailable {
		t.Fatalf("response = %+v, want fail-closed", resp)
	}
	if checker.calls != 0 {
		t.Fatalf("policy checker must not be called after roles error")
	}
}

// TestAuthorizeTenantMismatch 请求 tenant 与 token tid 不一致时拒绝，且不调策略。
func TestAuthorizeTenantMismatch(t *testing.T) {
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1"}}
	checker := &fakePolicyChecker{allow: true}
	client := newAuthorizeClient(t, verifier, &fakeStates{active: map[string]bool{"u1": true}}, checker)

	req := authorizeReq()
	req.TenantId = "t_other"
	resp, err := client.Authorize(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetAllowed() || resp.GetErrorCode() != grpcserver.CodeTenantMismatch {
		t.Fatalf("response = %+v", resp)
	}
	if checker.calls != 0 {
		t.Fatalf("policy checker must not be called on tenant mismatch")
	}
}

// TestAuthorizeDisabledUser 用户停用仍走 DB 直读即时生效，不调策略。
func TestAuthorizeDisabledUser(t *testing.T) {
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1"}}
	checker := &fakePolicyChecker{allow: true}
	client := newAuthorizeClient(t, verifier, &fakeStates{active: map[string]bool{"u1": false}}, checker)

	resp, err := client.Authorize(context.Background(), authorizeReq())
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetAllowed() || resp.GetErrorCode() != grpcserver.CodeUserDisabled {
		t.Fatalf("response = %+v", resp)
	}
	if checker.calls != 0 {
		t.Fatalf("policy checker must not be called for disabled user")
	}
}

// TestAuthorizePolicyErrorFailClosed 策略判定失败返回 503，不放行。
func TestAuthorizePolicyErrorFailClosed(t *testing.T) {
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1"}}
	checker := &fakePolicyChecker{err: &response.APIError{Code: response.CodeStateUnavailable}}
	client := newAuthorizeClient(t, verifier, &fakeStates{active: map[string]bool{"u1": true}}, checker)

	resp, err := client.Authorize(context.Background(), authorizeReq())
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetAllowed() || resp.GetErrorCode() != grpcserver.CodeStateUnavailable {
		t.Fatalf("response = %+v", resp)
	}
}

// TestAuthorizeDenyIsNotError 策略拒绝是正常结果（allowed=false、error_code 空），
// 不是系统错误——调用方据此返回 403 而非 503。
func TestAuthorizeDenyIsNotError(t *testing.T) {
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1"}}
	checker := &fakePolicyChecker{allow: false}
	client := newAuthorizeClient(t, verifier, &fakeStates{active: map[string]bool{"u1": true}}, checker)

	resp, err := client.Authorize(context.Background(), authorizeReq())
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetAllowed() || resp.GetErrorCode() != "" {
		t.Fatalf("deny must be clean result, got %+v", resp)
	}
}

// TestAuthorizeWithoutPolicyChecker 未注入策略快照时 fail-closed。
func TestAuthorizeWithoutPolicyChecker(t *testing.T) {
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1"}}
	listener := bufconn.Listen(1024 * 1024)
	srv := grpc.NewServer()
	authpb.RegisterAuthServiceServer(srv, grpcserver.NewServer(verifier, nil,
		&fakeStates{active: map[string]bool{"u1": true}}, admittedStub(7)))
	go func() { _ = srv.Serve(listener) }()
	t.Cleanup(func() { srv.Stop(); _ = listener.Close() })
	conn, err := grpc.NewClient("passthrough:///bufconn",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	resp, err := authpb.NewAuthServiceClient(conn).Authorize(context.Background(), authorizeReq())
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetAllowed() || resp.GetErrorCode() != grpcserver.CodeStateUnavailable {
		t.Fatalf("response = %+v", resp)
	}
}

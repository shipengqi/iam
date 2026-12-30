package grpcserver_test

import (
	"context"
	"net"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/grpcserver"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/scopecheck"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/platformauth"
	"github.com/iam-platform/iam/packages/go/platform/response"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"github.com/iam-platform/iam/packages/go/rbac"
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
	gotCtxTenant                                          string
	gotCtxTenantErr                                       error
	calls                                                 int
	roles                                                 []string
	rolesErr                                              error
	rolesCalls                                            int
	version                                               int64
}

// Evaluate 实现 grpcserver.PolicyChecker：一次调用同时给出决策、角色与版本。
// 测试 adapter 与生产 Snapshot 走同一个 seam，不再有匿名断言分支。
func (f *fakePolicyChecker) Evaluate(ctx context.Context, tenantID, subject, orgID, resource, action string, attrs map[string]any) (rbac.Decision, error) {
	f.calls++
	f.rolesCalls++
	f.gotTenant, f.gotSubject, f.gotOrg = tenantID, subject, orgID
	f.gotResource, f.gotAction, f.gotAttrs = resource, action, attrs
	f.gotCtxTenant, f.gotCtxTenantErr = db.ResolveTenant(ctx)
	if f.err != nil {
		return rbac.Decision{}, f.err
	}
	if f.rolesErr != nil {
		return rbac.Decision{}, f.rolesErr
	}
	return rbac.Decision{Allowed: f.allow, Roles: f.roles, Version: f.version}, nil
}

func (f *fakePolicyChecker) Check(ctx context.Context, tenantID, subject, orgID, resource, action string, attrs map[string]any) (bool, error) {
	f.calls++
	f.gotTenant, f.gotSubject, f.gotOrg = tenantID, subject, orgID
	f.gotResource, f.gotAction, f.gotAttrs = resource, action, attrs
	f.gotCtxTenant, f.gotCtxTenantErr = db.ResolveTenant(ctx)
	return f.allow, f.err
}

func (f *fakePolicyChecker) RolesFor(ctx context.Context, _, _ string) ([]string, error) {
	f.rolesCalls++
	f.gotCtxTenant, f.gotCtxTenantErr = db.ResolveTenant(ctx)
	return f.roles, f.rolesErr
}

func (f *fakePolicyChecker) Invalidate(string) {}

func newAuthorizeClient(t *testing.T, verifier grpcserver.TokenVerifier, states grpcserver.StateReader,
	checker grpcserver.PolicyChecker) authpb.AuthServiceClient {
	t.Helper()
	listener := bufconn.Listen(1024 * 1024)
	srv := grpc.NewServer()
	server := newTestServer(grpcserver.ServerDeps{Verifier: verifier, States: states, Admission: admittedStub(7), Policies: checker})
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
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "u_from_token", TenantID: "t1", Audience: oidc.AdminAudience, Roles: []string{"token_stale_role"}}}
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
	// RPC 入口在可信边界绑定租户，下层快照和状态读取无需自行猜测租户来源。
	if checker.gotCtxTenantErr != nil || checker.gotCtxTenant != "t1" {
		t.Fatalf("checker context tenant = %q / %v, want t1", checker.gotCtxTenant, checker.gotCtxTenantErr)
	}
	// 一跳合并：角色随鉴权响应带回且来自 DB，不合并 token 里的陈旧角色。
	if checker.rolesCalls != 1 || len(resp.GetRoles()) != 1 || resp.GetRoles()[0] != "db_authoritative_role" {
		t.Fatalf("roles = %v (snapshot calls = %d), want [db_authoritative_role] read once from snapshot", resp.GetRoles(), checker.rolesCalls)
	}
}

// An ordinary same-named role must go through policy and cannot become platform authority.
func TestB2AuthorizeBusinessSuperadminHasNoBypass(t *testing.T) {
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "u_admin", TenantID: "t1", Audience: oidc.AdminAudience, Roles: []string{"superadmin"}}}
	states := &fakeStates{active: map[string]bool{"u_admin": true}}
	checker := &fakePolicyChecker{roles: []string{"superadmin"}}
	client := newAuthorizeClient(t, verifier, states, checker)
	resp, err := client.Authorize(context.Background(), authorizeReq())
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetAllowed() || resp.GetPlatformAuthority() || checker.calls != 1 {
		t.Fatalf("business role bypassed policy: %+v calls=%d", resp, checker.calls)
	}
	req := authorizeReq()
	req.Resource = "/api/v1/tenants"
	resp, err = client.Authorize(context.Background(), req)
	if err != nil || resp.GetAllowed() || resp.GetPlatformAuthority() {
		t.Fatalf("business role acquired tenant governance: %+v %v", resp, err)
	}
}

// 租户自助配置路由必须走策略判定，不能被平台租户短路吞掉。
func TestAuthorizeTenantScopedConfigUsesPolicy(t *testing.T) {
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1", Audience: oidc.AdminAudience}}
	states := &fakeStates{active: map[string]bool{"u1": true}}
	checker := &fakePolicyChecker{allow: true, roles: []string{"admin"}}
	client := newAuthorizeClient(t, verifier, states, checker)

	req := authorizeReq()
	req.Resource = "/api/v1/tenants/me/config"
	resp, err := client.Authorize(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if !resp.GetAllowed() || checker.calls != 1 {
		t.Fatalf("tenant self-service config must use policy: allowed=%v calls=%d", resp.GetAllowed(), checker.calls)
	}
	if checker.gotResource != req.Resource {
		t.Fatalf("policy resource = %q, want %q", checker.gotResource, req.Resource)
	}
	if resp.GetPlatformAuthority() {
		t.Fatal("tenant-scoped route must not claim platform authority")
	}
}

// TestAuthorizeSuperadminStillRequiresTokenTenantMatch 平台超管再强也不能
// 伪造调用上下文：token tid 与请求 tenant 不一致时仍拒绝（防跨租户上下文伪造）。
// 方案 A 的"跨租户"体现在：superadmin bypass 该租户的策略表（见上一条），
// 平台端点（/api/v1/tenants）由 admin handler 按 path 参数操作目标租户，
// 而不是让 Authorize 接受不一致的 tenant_id。
func TestAuthorizeSuperadminStillRequiresTokenTenantMatch(t *testing.T) {
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "u_admin", TenantID: "t_admin", Audience: oidc.AdminAudience}}
	states := &fakeStates{active: map[string]bool{"u_admin": true}}
	checker := &fakePolicyChecker{roles: []string{"superadmin"}}
	client := newAuthorizeClient(t, verifier, states, checker)

	req := authorizeReq()
	req.TenantId = "t_business" // 与 token tid 不一致
	resp, err := client.Authorize(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetAllowed() || resp.GetErrorCode() != grpcserver.CodeTenantMismatch {
		t.Fatalf("tenant mismatch must be rejected even for superadmin, got %+v", resp)
	}
	if checker.calls != 0 || checker.rolesCalls != 0 {
		t.Fatal("tenant mismatch must be rejected before reading roles/policy")
	}
}

// TestAuthorizeNoSnapshotFailsClosed 策略快照是构造必需依赖：没有快照时
// 不存在可放行的请求（包括自称 superadmin 的 token 角色），装配期直接失败。
func TestAuthorizeNoSnapshotFailsClosed(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("authoritative module accepted a missing policy checker")
		}
	}()
	_ = grpcserver.NewServer(grpcserver.ServerDeps{})
}

// TestAuthorizeRolesErrorFailClosed 角色查询失败返回 503，不降级为空角色放行。
func TestAuthorizeRolesErrorFailClosed(t *testing.T) {
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1", Audience: oidc.AdminAudience}}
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
	if checker.calls != 1 {
		t.Fatalf("one Evaluate call expected on the single decision path, got %d", checker.calls)
	}
}

// TestAuthorizeTenantMismatch 请求 tenant 与 token tid 不一致时拒绝，且不调策略。
func TestAuthorizeTenantMismatch(t *testing.T) {
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1", Audience: oidc.AdminAudience}}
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
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1", Audience: oidc.AdminAudience}}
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
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1", Audience: oidc.AdminAudience}}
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
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1", Audience: oidc.AdminAudience}}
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

// TestAuthorizeRejectsConflictingTenantContext 调用上下文已有其他租户时，
// 声明的 token 租户不能覆盖它；这与 Snapshot/GormSource 的隔离防线一致。
func TestAuthorizeRejectsConflictingTenantContext(t *testing.T) {
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1", Audience: oidc.AdminAudience}}
	checker := &fakePolicyChecker{allow: true, roles: []string{"viewer"}}
	// context value 不经 gRPC wire 传输，直接调用服务端方法模拟同进程内
	// 上层已绑定其他租户的可信调用路径。
	server := newTestServer(grpcserver.ServerDeps{Verifier: verifier, States: &fakeStates{active: map[string]bool{"u1": true}}, Admission: admittedStub(7), Policies: checker})

	ctx := domain.WithTenant(context.Background(), "t2")
	resp, err := server.Authorize(ctx, authorizeReq())
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetAllowed() || resp.GetErrorCode() != grpcserver.CodeTenantMismatch {
		t.Fatalf("conflicting context response = %+v, want TENANT_MISMATCH", resp)
	}
	if checker.calls != 0 || checker.rolesCalls != 0 {
		t.Fatalf("policy snapshot must not run on conflict, calls=%d roles=%d", checker.calls, checker.rolesCalls)
	}
}

type fakePlatformChecker struct {
	authority                                               platformauth.Authority
	err                                                     error
	gotIdentityTenant, gotSubject, gotTarget, gotCapability string
}

func (f *fakePlatformChecker) Authorize(_ context.Context, identityTenant, subject, target, capability string) (platformauth.Authority, error) {
	f.gotIdentityTenant, f.gotSubject, f.gotTarget, f.gotCapability = identityTenant, subject, target, capability
	return f.authority, f.err
}

// TestAuthorizeCrossTenantPlatformTarget 守护 C2：目标租户与身份所属域不同时，
// identity 仍返回完整事实；平台授权路径可以据此继续，不会被 TENANT_MISMATCH 吞掉。
func TestAuthorizeCrossTenantPlatformTarget(t *testing.T) {
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "p1", TenantID: "pid", Audience: oidc.AdminAudience}}
	states := &fakeStates{active: map[string]bool{"p1": true}}
	checker := &fakePolicyChecker{allow: true}
	platform := &fakePlatformChecker{authority: platformauth.Authority{Platform: true, Allowed: true}}
	server := newTestServer(grpcserver.ServerDeps{Verifier: verifier, States: states, Admission: admittedStub(7), Policies: checker, Platform: platform})

	req := authorizeReq()
	req.TenantId = "tid"
	resp, err := server.Authorize(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if !resp.GetAllowed() || !resp.GetPlatformAuthority() || resp.GetErrorCode() != "" ||
		resp.GetTenantId() != "tid" || resp.GetIdentityTenantId() != "pid" {
		t.Fatalf("cross-tenant platform response = %+v", resp)
	}
	if platform.gotIdentityTenant != "pid" || platform.gotTarget != "tid" ||
		platform.gotCapability != "tenant.manage" || platform.gotSubject != "p1" {
		t.Fatalf("platform grants = %+v", platform)
	}
	if checker.calls != 0 {
		t.Fatalf("platform authority must short-circuit policy evaluation, calls=%d", checker.calls)
	}

	// 同租户时 capability 回落到 platform.manage，目标仍是身份所属域。
	req.TenantId = "pid"
	resp, err = server.Authorize(context.Background(), req)
	if err != nil || !resp.GetAllowed() || platform.gotCapability != "platform.manage" || platform.gotTarget != "pid" {
		t.Fatalf("same-tenant platform response = %+v / %v, grants = %+v", resp, err, platform)
	}
}

// TestAuthorizeBindFailureNeverEntersCrossTenantPath 保护可信边界：
// 上层 context 已绑定其他租户导致 BindTenant 失败时，即使目标租户也不同，
// 也不能把 mismatch 当作合法跨租户平台路径并带着未绑定的 context 调平台 checker。
func TestAuthorizeBindFailureNeverEntersCrossTenantPath(t *testing.T) {
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "p1", TenantID: "pid", Audience: oidc.AdminAudience}}
	states := &fakeStates{active: map[string]bool{"p1": true}}
	platform := &fakePlatformChecker{authority: platformauth.Authority{Platform: true, Allowed: true}}
	server := newTestServer(grpcserver.ServerDeps{Verifier: verifier, States: states, Admission: admittedStub(7), Policies: &fakePolicyChecker{allow: true}, Platform: platform})

	ctx := domain.WithTenant(context.Background(), "already-bound")
	req := authorizeReq()
	req.TenantId = "tid"
	resp, err := server.Authorize(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetAllowed() || resp.GetErrorCode() != grpcserver.CodeTenantMismatch {
		t.Fatalf("response = %+v", resp)
	}
	if platform.gotTarget != "" || states.userActiveCalls != 0 {
		t.Fatalf("bind failure reached downstream: platform=%+v states=%d", platform, states.userActiveCalls)
	}
}

// TestAuthorizeCrossTenantWithoutGrantDenies 平台 checker 存在但未授予平台权限时，
// 目标租户不同仍按 TENANT_MISMATCH 拒绝，且不做策略判定。
func TestAuthorizeCrossTenantWithoutGrantDenies(t *testing.T) {
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1", Audience: oidc.AdminAudience}}
	checker := &fakePolicyChecker{allow: true}
	platform := &fakePlatformChecker{authority: platformauth.Authority{Platform: false}}
	server := newTestServer(grpcserver.ServerDeps{Verifier: verifier, States: &fakeStates{active: map[string]bool{"u1": true}}, Admission: admittedStub(7), Policies: checker, Platform: platform})

	req := authorizeReq()
	req.TenantId = "other"
	resp, err := server.Authorize(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetAllowed() || resp.GetErrorCode() != grpcserver.CodeTenantMismatch || checker.calls != 0 {
		t.Fatalf("response = %+v, checker calls = %d", resp, checker.calls)
	}
}

func TestAuthorizeUsesSemanticPermissionFields(t *testing.T) {
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1", Audience: oidc.AdminAudience}}
	states := &fakeStates{active: map[string]bool{"u1": true}}
	checker := &fakePolicyChecker{allow: true}
	client := newAuthorizeClient(t, verifier, states, checker)

	req := authorizeReq()
	req.PermissionResource = "org:read"
	req.PermissionAction = "read"
	if _, err := client.Authorize(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if checker.gotResource != "org:read" || checker.gotAction != "read" {
		t.Fatalf("policy coords = %q/%q, want org:read/read", checker.gotResource, checker.gotAction)
	}
}

// TestAuthorizeIgnoresPermissionAttrs 证明 attrs 无法覆盖授权主键：
// 语义坐标只读显式字段，旧 key 一律忽略。
func TestAuthorizeIgnoresPermissionAttrs(t *testing.T) {
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1", Audience: oidc.AdminAudience}}
	states := &fakeStates{active: map[string]bool{"u1": true}}
	checker := &fakePolicyChecker{allow: true}
	client := newAuthorizeClient(t, verifier, states, checker)

	req := authorizeReq()
	req.PermissionResource = "org:read"
	req.PermissionAction = "read"
	req.Attrs["iam.permission.resource"] = "*"
	req.Attrs["iam.permission.action"] = "*"
	if _, err := client.Authorize(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if checker.gotResource != "org:read" || checker.gotAction != "read" {
		t.Fatalf("attrs overrode policy coords: %q/%q", checker.gotResource, checker.gotAction)
	}
}

// TestAuthorizeScopeIsAuthorizationCeiling 证明 scope 真正参与判定：
// 应用 token 的业务 scope 未覆盖请求的语义坐标时在策略判定之前拒绝，
// 与 RBAC 拒绝区分为 SCOPE_INSUFFICIENT。
func TestAuthorizeScopeIsAuthorizationCeiling(t *testing.T) {
	verifier := fakeVerifier{claims: oidc.TokenClaims{
		Subject: "u1", TenantID: "t1", Audience: "https://orders.example", Scope: "openid orders:read",
	}}
	states := &fakeStates{active: map[string]bool{"u1": true}}
	checker := &fakePolicyChecker{allow: true}
	client := newAuthorizeClient(t, verifier, states, checker)

	req := authorizeReq()
	req.PermissionResource = "orders:write"
	req.PermissionAction = "write"
	resp, err := client.Authorize(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetAllowed() || resp.GetErrorCode() != grpcserver.CodeScopeInsufficient {
		t.Fatalf("out-of-scope response = %+v", resp)
	}
	if checker.calls != 0 {
		t.Fatalf("scope rejection must short-circuit policy evaluation, calls = %d", checker.calls)
	}

	req.PermissionResource = "orders:read"
	req.PermissionAction = "read"
	resp, err = client.Authorize(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if !resp.GetAllowed() || resp.GetErrorCode() != "" || checker.calls != 1 {
		t.Fatalf("in-scope response = %+v, calls = %d", resp, checker.calls)
	}
}

// TestAuthorizeBuiltinScopeUsesRBACOnly 保留 IAM 管理面语义：受众为 iam-admin
// 的管理面 token 即使只带 OIDC 内建 scope 也由管理面 RBAC 判定，不会被 OAuth
// 授权面误拒。
func TestAuthorizeBuiltinScopeUsesRBACOnly(t *testing.T) {
	verifier := fakeVerifier{claims: oidc.TokenClaims{
		Subject: "u1", TenantID: "t1", Audience: oidc.AdminAudience, Scope: "openid profile",
	}}
	states := &fakeStates{active: map[string]bool{"u1": true}}
	checker := &fakePolicyChecker{allow: true}
	client := newAuthorizeClient(t, verifier, states, checker)

	req := authorizeReq()
	req.PermissionResource = "users:read"
	req.PermissionAction = "read"
	resp, err := client.Authorize(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if !resp.GetAllowed() || checker.calls != 1 {
		t.Fatalf("management token was rejected by scope gate: %+v calls=%d", resp, checker.calls)
	}
}

// TestAuthorizeBusinessBuiltinOnlyScopeDenied 守护 R01：业务资源 token 即使只带
// OIDC 内建 scope，也必须过 scope 覆盖检查，不能按「没有业务 scope」当成管理面
// token 直接走 RBAC。默认受众 iam-userinfo 与自定义资源受众都适用。
func TestAuthorizeBusinessBuiltinOnlyScopeDenied(t *testing.T) {
	for _, audience := range []string{oidc.UserinfoAudience, "https://orders.example"} {
		verifier := fakeVerifier{claims: oidc.TokenClaims{
			Subject: "u1", TenantID: "t1", Audience: audience, Scope: "openid profile",
		}}
		checker := &fakePolicyChecker{allow: true}
		client := newAuthorizeClient(t, verifier, &fakeStates{active: map[string]bool{"u1": true}}, checker)

		req := authorizeReq()
		req.PermissionResource = "orders:read"
		req.PermissionAction = "read"
		resp, err := client.Authorize(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.GetAllowed() || resp.GetErrorCode() != grpcserver.CodeScopeInsufficient {
			t.Fatalf("audience %q builtin-only token = %+v, want SCOPE_INSUFFICIENT", audience, resp)
		}
		if checker.calls != 0 {
			t.Fatalf("audience %q scope rejection must short-circuit policy, calls=%d", audience, checker.calls)
		}
	}
}

// TestAuthorizeBusinessNarrowedScopeDenied 守护 R01：请求的业务 scope 在 Narrow
// 后全部被裁掉、只剩内建 scope 时，业务 token 同样不得跳过覆盖检查。
func TestAuthorizeBusinessNarrowedScopeDenied(t *testing.T) {
	narrowed := scopecheck.Narrow("openid orders:read orders:write", func(string) bool { return false })
	if narrowed != "openid" {
		t.Fatalf("narrowed scope = %q, want openid", narrowed)
	}
	verifier := fakeVerifier{claims: oidc.TokenClaims{
		Subject: "u1", TenantID: "t1", Audience: "https://orders.example", Scope: narrowed,
	}}
	checker := &fakePolicyChecker{allow: true}
	client := newAuthorizeClient(t, verifier, &fakeStates{active: map[string]bool{"u1": true}}, checker)

	req := authorizeReq()
	req.PermissionResource = "orders:read"
	req.PermissionAction = "read"
	resp, err := client.Authorize(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetAllowed() || resp.GetErrorCode() != grpcserver.CodeScopeInsufficient || checker.calls != 0 {
		t.Fatalf("narrowed-scope token = %+v calls=%d, want SCOPE_INSUFFICIENT", resp, checker.calls)
	}
}

// TestAuthorizeConsoleAdminScopeKeepsWildcard 记录既定契约：console:admin 仍是
// 唯一通配业务权限码，是否放行仍由 RBAC 决定；管理面受众判定不改变该语义。
func TestAuthorizeConsoleAdminScopeKeepsWildcard(t *testing.T) {
	claims := oidc.TokenClaims{
		Subject: "u1", TenantID: "t1", Audience: "https://orders.example", Scope: "openid console:admin",
	}
	req := authorizeReq()
	req.PermissionResource = "orders:delete"
	req.PermissionAction = "delete"

	allowClient := newAuthorizeClient(t, fakeVerifier{claims: claims},
		&fakeStates{active: map[string]bool{"u1": true}}, &fakePolicyChecker{allow: true})
	resp, err := allowClient.Authorize(context.Background(), req)
	if err != nil || !resp.GetAllowed() || resp.GetErrorCode() != "" {
		t.Fatalf("console:admin allow response = %+v / %v", resp, err)
	}

	denyChecker := &fakePolicyChecker{allow: false}
	denyClient := newAuthorizeClient(t, fakeVerifier{claims: claims},
		&fakeStates{active: map[string]bool{"u1": true}}, denyChecker)
	resp, err = denyClient.Authorize(context.Background(), req)
	if err != nil || resp.GetAllowed() || resp.GetErrorCode() != "" || denyChecker.calls != 1 {
		t.Fatalf("console:admin deny response = %+v / %v calls=%d", resp, err, denyChecker.calls)
	}
}

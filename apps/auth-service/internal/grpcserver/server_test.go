package grpcserver_test

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
	"time"

	authcred "github.com/iam-platform/iam/apps/auth-service/internal/credentialrevocation"
	"github.com/iam-platform/iam/apps/auth-service/internal/grpcserver"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	"github.com/iam-platform/iam/packages/go/platform/db"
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
	active map[string]bool
	roles  []string
	err    error
	// 权威状态查询计数：准入拒绝时这些下游查询必须为 0。
	userActiveCalls  int
	usersActiveCalls int
	rolesCalls       int

	gotCtxTenant    string
	gotCtxTenantErr error
}

// calls 返回 fakeStates 被访问的总次数。
func (f *fakeStates) calls() int {
	return f.userActiveCalls + f.usersActiveCalls + f.rolesCalls
}

func (f *fakeStates) UserActive(ctx context.Context, _, userID string) (bool, error) {
	f.userActiveCalls++
	f.gotCtxTenant, f.gotCtxTenantErr = db.ResolveTenant(ctx)
	if f.err != nil {
		return false, f.err
	}
	return f.active[userID], nil
}

func (f *fakeStates) UsersActive(_ context.Context, _ string, ids []string) (map[string]bool, error) {
	f.usersActiveCalls++
	out := map[string]bool{}
	for _, id := range ids {
		out[id] = f.active[id]
	}
	return out, f.err
}

func (f *fakeStates) RolesForUser(context.Context, string, string) ([]string, error) {
	f.rolesCalls++
	return f.roles, f.err
}

type fakeSessions struct {
	sessions map[string]*sso.Session
	err      error
	// getCalls 记录 session 查询次数：准入拒绝时必须为 0。
	getCalls int
}

func (f *fakeSessions) GetByHandle(_ context.Context, tenantID, handle string) (*sso.Session, error) {
	f.getCalls++
	if f.err != nil {
		return nil, f.err
	}
	return f.sessions[tenantID+":"+handle], nil
}

// newClient 装配一个内存 gRPC 服务。admission 是构造必需依赖，测试用 StubAdmission 注入。
func newClient(t *testing.T, verifier grpcserver.TokenVerifier, sessions grpcserver.SessionStore,
	states grpcserver.StateReader, admission tenantadmission.TenantAdmission,
	revocations ...oidc.RevocationStore) authpb.AuthServiceClient {
	return newClientWithBumper(t, verifier, sessions, states, admission, &stubBumper{}, revocations...)
}

func newClientWithBumper(t *testing.T, verifier grpcserver.TokenVerifier, sessions grpcserver.SessionStore,
	states grpcserver.StateReader, admission tenantadmission.TenantAdmission,
	bumper credentialstate.Bumper, revocations ...oidc.RevocationStore) authpb.AuthServiceClient {
	t.Helper()
	listener := bufconn.Listen(1024 * 1024)
	srv := grpc.NewServer()
	var revStore oidc.RevocationStore
	if len(revocations) > 0 {
		revStore = revocations[0]
	} else {
		revStore = oidc.NewMemoryRevocationStore()
	}
	var sessionCleaner *sso.MemoryStore
	if mem, ok := sessions.(*sso.MemoryStore); ok {
		sessionCleaner = mem
	}
	rev := platformcred.New(authcred.NewRedisSink(revStore, sessionCleaner, bumper), nil, oidc.DefaultRevocationTTL)
	deps := grpcserver.ServerDeps{Verifier: verifier, Sessions: sessions, States: states, Admission: admission, Revocation: rev}
	server := newTestServer(deps)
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

// admittedStub 返回一个放行默认配置、指定策略版本的准入桩。
func admittedStub(policyVersion int64) *tenantadmission.StubAdmission {
	stub := tenantadmission.NewStubAdmission()
	stub.SetAdmitted(tenantadmission.NewAdmission(domain.DefaultTenantConfig(), "", policyVersion))
	return stub
}

// TestValidateTokenRejectsCrossRegionTenant 证明 gRPC 入口只通过 GRPCCodeFor 映射错误，
// 且准入拒绝时权威状态查询次数为 0（准入先于一切下游）。
func TestValidateTokenRejectsCrossRegionTenant(t *testing.T) {
	states := &fakeStates{active: map[string]bool{"u1": true}}
	stub := tenantadmission.NewStubAdmission()
	stub.SetErr(tenantadmission.RegionDenial())
	client := newClient(t,
		fakeVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1"}}, nil, states, stub)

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
	if states.calls() != 0 {
		t.Fatalf("denied validation touched authoritative state %d times", states.calls())
	}
}

// TestValidateTokenRejectsUnavailableTenant 状态不可用时同样拒绝，不查权威状态。
func TestValidateTokenRejectsUnavailableTenant(t *testing.T) {
	states := &fakeStates{active: map[string]bool{"u1": true}}
	stub := tenantadmission.NewStubAdmission()
	stub.SetErr(tenantadmission.UnavailableDenial())
	client := newClient(t,
		fakeVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1"}}, nil, states, stub)

	resp, err := client.ValidateToken(context.Background(), &authpb.ValidateTokenRequest{TenantId: "t1", Token: "jwt"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetValid() || resp.GetErrorCode() != grpcserver.CodeStateUnavailable {
		t.Fatalf("unavailable response = %+v", resp)
	}
	if states.calls() != 0 {
		t.Fatalf("denied validation touched authoritative state %d times", states.calls())
	}
}

func TestValidateTokenUsesAuthoritativeState(t *testing.T) {
	verifier := fakeVerifier{claims: oidc.TokenClaims{
		Subject: "u1", TenantID: "t1", Roles: []string{"stale_admin"}, PolicyVersion: 1,
	}}
	states := &fakeStates{active: map[string]bool{"u1": true}}
	// 角色唯一来源是策略快照；pv 唯一来源是已准入上下文。
	checker := &fakePolicyChecker{roles: []string{"tenant_admin"}}
	server := newTestServer(grpcserver.ServerDeps{
		Verifier: verifier, States: states, Admission: admittedStub(7), Policies: checker,
	})
	ctx := domain.WithTenant(context.Background(), "t1")

	resp, err := server.ValidateToken(ctx, &authpb.ValidateTokenRequest{TenantId: "t1", Token: "jwt"})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.GetValid() || resp.GetUserId() != "u1" || resp.GetTenantId() != "t1" {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if len(resp.GetRoles()) != 1 || resp.GetRoles()[0] != "tenant_admin" {
		t.Fatalf("roles must come from the policy snapshot, got %v", resp.GetRoles())
	}
	if resp.GetPolicyVersion() != 7 {
		t.Fatalf("policy_version = %d, want 7", resp.GetPolicyVersion())
	}
}

// TestValidateTokenNormalizesZeroPolicyVersion 是「pv 回退」删除后的守护用例：
// DB 里 policy_version=0 的租户经 Admit 归一化为 1，gRPC 必须返回 1，
// 而不是 token 里的旧值 5；若回退重现，这里会返回 5。
//
// 用真实 tenantadmission.Service + 内存数据源，让「0 → 1」真的在 module 出口发生，
// 而不是直接喂一个已经归一化好的 StubAdmission。
func TestValidateTokenNormalizesZeroPolicyVersion(t *testing.T) {
	verifier := fakeVerifier{claims: oidc.TokenClaims{
		Subject: "u1", TenantID: "t1", PolicyVersion: 5,
	}}
	states := &fakeStates{active: map[string]bool{"u1": true}, roles: []string{}}
	source := tenantadmission.NewMemoryTenantSource()
	source.Set("t1", tenantadmission.DefaultSnapshot("", 0)) // policy_version 未初始化
	admission := tenantadmission.NewService(source, "", time.Minute)
	client := newClient(t, verifier, nil, states, admission)

	resp, err := client.ValidateToken(context.Background(), &authpb.ValidateTokenRequest{TenantId: "t1", Token: "jwt"})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.GetValid() {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if resp.GetPolicyVersion() != tenantadmission.DefaultPolicyVersion {
		t.Fatalf("policy_version = %d, want %d (DB 0 必须归一化为 1，token claim 不得泄漏)",
			resp.GetPolicyVersion(), tenantadmission.DefaultPolicyVersion)
	}
}

func TestValidateTokenRejectsDisabledUserAndMismatch(t *testing.T) {
	states := &fakeStates{active: map[string]bool{"u1": false}}
	client := newClient(t, fakeVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1"}}, nil, states, admittedStub(1))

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
	client := newClient(t, fakeVerifier{err: errors.New("oidc: token expired")}, nil, nil, admittedStub(1))
	resp, err := client.ValidateToken(context.Background(), &authpb.ValidateTokenRequest{TenantId: "t1", Token: "jwt"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetValid() || resp.GetErrorCode() != grpcserver.CodeTokenExpired {
		t.Fatalf("expired response = %+v", resp)
	}
}

func TestValidateTokenMapsRevokedError(t *testing.T) {
	client := newClient(t, fakeVerifier{err: oidc.ErrTokenRevoked}, nil, nil, admittedStub(1))
	resp, err := client.ValidateToken(context.Background(), &authpb.ValidateTokenRequest{TenantId: "t1", Token: "jwt"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetValid() || resp.GetErrorCode() != grpcserver.CodeTokenRevoked {
		t.Fatalf("revoked response = %+v", resp)
	}
}

type stubBumper struct {
	calls []string
	err   error
}

func (s *stubBumper) Bump(_ context.Context, tenantID, userID string) error {
	s.calls = append(s.calls, tenantID+":"+userID)
	return s.err
}

func TestRevokeUserTokens(t *testing.T) {
	store := oidc.NewMemoryRevocationStore()
	bumper := &stubBumper{}
	sessions := sso.NewMemoryStore()
	ctx := context.Background()
	if _, err := sessions.Create(ctx, "t1", "u1", time.Hour); err != nil {
		t.Fatal(err)
	}
	client := newClientWithBumper(t, fakeVerifier{}, sessions, nil, admittedStub(1), bumper, store)

	resp, err := client.RevokeUserTokens(ctx, &authpb.RevokeUserTokensRequest{TenantId: "t1", UserId: "u1"})
	if err != nil || !resp.GetRevoked() {
		t.Fatalf("revoke response = %+v, err = %v", resp, err)
	}
	// 跨服务全局下线经权威撤销模块：先递增权威代际、再写用户标记，并清理用户会话。
	if !reflect.DeepEqual(bumper.calls, []string{"t1:u1"}) {
		t.Fatalf("credential generation bumps = %v", bumper.calls)
	}
	remaining, err := sessions.ListByUser(ctx, "t1", "u1")
	if err != nil || len(remaining) != 0 {
		t.Fatalf("remaining sessions after global sign-out = %+v, err = %v, want 0", remaining, err)
	}
	marker, err := store.IsRevoked(ctx, oidc.TokenClaims{TenantID: "t1", Subject: "u1"})
	if err != nil || marker {
		t.Fatalf("user marker is auxiliary only: marker=%v err=%v", marker, err)
	}

	_, err = client.RevokeUserTokens(ctx, &authpb.RevokeUserTokensRequest{TenantId: "t1"})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("missing user id should be InvalidArgument, got %v", err)
	}
}

// TestRevokeUserTokensMissingAccountReturnsNotFound 守护 ADR-0005：
// 账号不存在是确定性业务结果（codes.NotFound），不误报为 codes.Unavailable。
func TestRevokeUserTokensMissingAccountReturnsNotFound(t *testing.T) {
	bumper := &stubBumper{err: credentialstate.ErrAccountNotFound}
	client := newClientWithBumper(t, fakeVerifier{}, nil, nil, admittedStub(1), bumper, oidc.NewMemoryRevocationStore())
	_, err := client.RevokeUserTokens(context.Background(), &authpb.RevokeUserTokensRequest{TenantId: "t1", UserId: "missing"})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("missing account code = %v, want NotFound (%v)", status.Code(err), err)
	}
}

// TestRevokeUserTokensFailureReturnsUnavailable 证明服务端不再返回伪成功。
func TestRevokeUserTokensFailureReturnsUnavailable(t *testing.T) {
	client := newClient(t, fakeVerifier{}, nil, nil, admittedStub(1), failingRevocationStore{})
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
func (failingRevocationStore) RevokeFamily(context.Context, string, string, time.Duration) error {
	return errors.New("redis down")
}

func TestGetSessionAndCheckUsers(t *testing.T) {
	sessions := &fakeSessions{sessions: map[string]*sso.Session{
		"t1:s1": {Handle: "s1", TenantID: "t1", UserID: "u1", ExpiresAt: time.Now().Add(time.Hour)},
	}}
	states := &fakeStates{active: map[string]bool{"u1": true, "u2": false}}
	client := newClient(t, fakeVerifier{}, sessions, states, admittedStub(1))

	sess, err := client.GetSession(context.Background(), &authpb.GetSessionRequest{TenantId: "t1", SessionId: "s1"})
	if err != nil || !sess.GetActive() || sess.GetUserId() != "u1" {
		t.Fatalf("get session response = %+v, err = %v", sess, err)
	}
	if sess.GetErrorCode() != "" {
		t.Fatalf("successful get session must have empty error_code, got %q", sess.GetErrorCode())
	}
	sess, err = client.GetSession(context.Background(), &authpb.GetSessionRequest{TenantId: "t1", SessionId: "missing"})
	if err != nil || sess.GetActive() {
		t.Fatalf("missing session response = %+v, err = %v", sess, err)
	}
	// 无此会话是正常查询结果，error_code 必须为空——调用方据此区分「被拒绝」。
	if sess.GetErrorCode() != "" {
		t.Fatalf("missing session error_code = %q, want empty (vs admission denial)", sess.GetErrorCode())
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

// TestGetSessionReportsRedisFailure 守护 N11：SSO Session 查询故障必须与
// 「会话不存在」分开，返回 STATE_UNAVAILABLE 让客户端等待恢复而非重新登录。
func TestGetSessionReportsRedisFailure(t *testing.T) {
	sessions := &fakeSessions{err: errors.New("redis down")}
	states := &fakeStates{active: map[string]bool{}}
	client := newClient(t, fakeVerifier{}, sessions, states, admittedStub(1))

	resp, err := client.GetSession(context.Background(),
		&authpb.GetSessionRequest{TenantId: "t1", SessionId: "s1"})
	if err != nil {
		t.Fatalf("session lookup failure must be a response body: %v", err)
	}
	if resp.GetActive() || resp.GetErrorCode() != grpcserver.CodeStateUnavailable {
		t.Fatalf("redis failure response = %+v, want STATE_UNAVAILABLE", resp)
	}
}

// TestGetSessionRejectsDeniedTenants 守护 C9：跨区/停用租户不得读到 Active=true。
// 准入失败与 ValidateToken 一样返回 fail-closed 响应体 + nil error（不再给 admin 的
// resilient client 一个可重试的 codes.Unavailable），且不触碰 session 与权威状态查询。
// 原因码映射（地域 -> TENANT_REGION_MISMATCH，不可用 -> STATE_UNAVAILABLE）由
// TestValidateTokenRejectsCrossRegionTenant / ...UnavailableTenant 守护同一 admissionCode。
func TestGetSessionRejectsDeniedTenants(t *testing.T) {
	for _, tc := range []struct {
		name     string
		denial   error
		wantCode string
	}{
		{"region", tenantadmission.RegionDenial(), grpcserver.CodeTenantRegionMismatch},
		{"disabled", tenantadmission.TenantDisabledDenial("suspended"), grpcserver.CodeTenantDisabled},
		{"deleted", tenantadmission.TenantDeletedDenial(), grpcserver.CodeTenantDeleted},
		{"not found", tenantadmission.TenantNotFoundDenial(), grpcserver.CodeTenantNotFound},
		{"unavailable", tenantadmission.UnavailableDenial(), grpcserver.CodeStateUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sessions := &fakeSessions{sessions: map[string]*sso.Session{
				"t1:s1": {Handle: "s1", TenantID: "t1", UserID: "u1", ExpiresAt: time.Now().Add(time.Hour)},
			}}
			states := &fakeStates{active: map[string]bool{"u1": true}}
			stub := tenantadmission.NewStubAdmission()
			stub.SetErr(tc.denial)
			client := newClient(t, fakeVerifier{}, sessions, states, stub)

			resp, err := client.GetSession(context.Background(),
				&authpb.GetSessionRequest{TenantId: "t1", SessionId: "s1"})
			if err != nil {
				t.Fatalf("admission denial must be a response body, got status error %v", err)
			}
			if resp == nil || resp.GetActive() || resp.GetUserId() != "" {
				t.Fatalf("denied session response = %+v, want fail-closed body", resp)
			}
			if resp.GetErrorCode() != tc.wantCode {
				t.Fatalf("error_code = %q, want %q", resp.GetErrorCode(), tc.wantCode)
			}
			if sessions.getCalls != 0 {
				t.Fatalf("denied GetSession queried sessions %d times", sessions.getCalls)
			}
			if states.calls() != 0 {
				t.Fatalf("denied GetSession touched authoritative state %d times", states.calls())
			}
			if stub.CallCount() != 1 {
				t.Fatalf("admission calls = %d, want 1", stub.CallCount())
			}
		})
	}
}

// TestCheckUsersRejectsDeniedTenants 守护 C9：跨区/停用租户拿不到任何 Active=true。
// 准入失败与 ValidateToken 一样返回 fail-closed 响应体 + nil error，权威状态查询为 0。
func TestCheckUsersRejectsDeniedTenants(t *testing.T) {
	for _, tc := range []struct {
		name     string
		denial   error
		wantCode string
	}{
		{"region", tenantadmission.RegionDenial(), grpcserver.CodeTenantRegionMismatch},
		{"disabled", tenantadmission.TenantDisabledDenial("suspended"), grpcserver.CodeTenantDisabled},
		{"deleted", tenantadmission.TenantDeletedDenial(), grpcserver.CodeTenantDeleted},
		{"not found", tenantadmission.TenantNotFoundDenial(), grpcserver.CodeTenantNotFound},
		{"unavailable", tenantadmission.UnavailableDenial(), grpcserver.CodeStateUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			states := &fakeStates{active: map[string]bool{"u1": true}}
			stub := tenantadmission.NewStubAdmission()
			stub.SetErr(tc.denial)
			client := newClient(t, fakeVerifier{}, nil, states, stub)

			resp, err := client.CheckUsers(context.Background(),
				&authpb.CheckUsersRequest{TenantId: "t1", UserIds: []string{"u1"}})
			if err != nil {
				t.Fatalf("admission denial must be a response body, got status error %v", err)
			}
			if resp == nil || len(resp.GetActive()) != 1 || resp.GetActive()["u1"] {
				t.Fatalf("denied check users response = %+v, want all-false body", resp)
			}
			if resp.GetErrorCode() != tc.wantCode {
				t.Fatalf("error_code = %q, want %q", resp.GetErrorCode(), tc.wantCode)
			}
			if states.calls() != 0 {
				t.Fatalf("denied CheckUsers touched authoritative state %d times", states.calls())
			}
			if stub.CallCount() != 1 {
				t.Fatalf("admission calls = %d, want 1", stub.CallCount())
			}
		})
	}
}

// TestValidateTokenBindsAndRejectsTenantContext 验证 ValidateToken 在可信边界
// 绑定/复用租户 context；冲突租户拒绝且不触碰权威状态。
func TestValidateTokenBindsAndRejectsTenantContext(t *testing.T) {
	verifier := fakeVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1"}}

	okStates := &fakeStates{active: map[string]bool{"u1": true}}
	okClient := newClient(t, verifier, nil, okStates, admittedStub(7))
	ok, err := okClient.ValidateToken(context.Background(), &authpb.ValidateTokenRequest{Token: "jwt", TenantId: "t1"})
	if err != nil || !ok.GetValid() {
		t.Fatalf("validate with missing context = %+v / %v", ok, err)
	}
	if okStates.gotCtxTenantErr != nil || okStates.gotCtxTenant != "t1" {
		t.Fatalf("state reader tenant = %q / %v, want t1", okStates.gotCtxTenant, okStates.gotCtxTenantErr)
	}

	conflictStates := &fakeStates{active: map[string]bool{"u1": true}}
	// context value 不经 gRPC wire 传输，直接调用服务端方法模拟同进程内
	// 上层已绑定其他租户的可信调用路径。
	conflictServer := newTestServer(grpcserver.ServerDeps{Verifier: verifier, States: conflictStates, Admission: admittedStub(7)})
	ctx := domain.WithTenant(context.Background(), "t2")
	resp, err := conflictServer.ValidateToken(ctx, &authpb.ValidateTokenRequest{Token: "jwt", TenantId: "t1"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.GetValid() || resp.GetErrorCode() != grpcserver.CodeTenantMismatch {
		t.Fatalf("conflicting context response = %+v, want TENANT_MISMATCH", resp)
	}
	if conflictStates.calls() != 0 {
		t.Fatalf("conflicting context touched state %d times", conflictStates.calls())
	}
}

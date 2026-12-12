package oidc_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// sinkForTest 把读侧 RevocationStore 适配为 C3 Sink，保证测试里读写共享同一真相源。
type sinkForTest struct{ store oidc.RevocationStore }

func (sinkForTest) BumpCredentialVersion(context.Context, platformcred.Scope) error { return nil }

func (s sinkForTest) RevokeUser(ctx context.Context, scope platformcred.Scope, ttl time.Duration) error {
	return s.store.RevokeUser(ctx, scope.TenantID, scope.UserID, ttl)
}

func (sinkForTest) DeleteUserSessions(context.Context, platformcred.Scope) error { return nil }
func (sinkForTest) DeleteSession(context.Context, platformcred.Scope) error      { return nil }

func (s sinkForTest) RevokeFamily(ctx context.Context, scope platformcred.Scope, ttl time.Duration) error {
	return s.store.RevokeFamily(ctx, scope.TenantID, scope.FamilyID, ttl)
}

func (s sinkForTest) RevokeSession(ctx context.Context, scope platformcred.Scope, ttl time.Duration) error {
	return s.store.RevokeSession(ctx, scope.TenantID, scope.SessionID, ttl)
}

func (s sinkForTest) RevokeJTI(ctx context.Context, scope platformcred.Scope, ttl time.Duration) error {
	return s.store.RevokeJTI(ctx, scope.JTI, ttl)
}

// revocationReaderForTest 是 C3 读侧子集的测试镜像（oidc 内部接口未导出）。
type revocationReaderForTest interface {
	IsRevoked(ctx context.Context, claims oidc.TokenClaims) (bool, error)
}

func newRefreshStoreForTest(readSide revocationReaderForTest, writeSide platformcred.SubjectRevocation) *oidc.RedisRefreshStore {
	return oidc.NewRefreshStore(
		onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts), writeSide, readSide)
}


// rotateForTest 只走生产的 Commit seam。旧 consume-first Rotate 已删除，
// 撤销契约测试必须打在真实判定路径上。
func rotateForTest(ctx context.Context, refresh *oidc.RedisRefreshStore, token string) (string, error) {
	responseValue, err := refresh.Commit(ctx, token, "app1", "", "", func(newToken string, _ oidc.RefreshFacts) (*oidc.TokenResponse, time.Time, error) {
		return &oidc.TokenResponse{AccessToken: "access-" + newToken, RefreshToken: newToken,
			TokenType: "Bearer", ExpiresIn: 900, Scope: "openid"}, time.Now().Add(time.Hour), nil
	})
	if err != nil {
		return "", err
	}
	return responseValue.RefreshToken, nil
}

// TestC3RevocationMustBlockUnusedRefreshToken 是 QA 复现用例：
// 管理面停用/改密写入 C3 user marker 后，未被重放、未过期的旧 refresh token
// 也必须无法轮换出新 token（此前本地第二状态与 C3 互不相通而放行）。
func TestC3RevocationMustBlockUnusedRefreshToken(t *testing.T) {
	ctx := flowTestContext("t1", "app1")
	readSide := oidc.NewMemoryRevocationStore()
	writeSide := platformcred.New(sinkForTest{store: readSide}, nil, time.Hour)
	refresh := newRefreshStoreForTest(readSide, writeSide)

	oldIssuedAt := time.Now().Add(-time.Hour).Unix()
	if err := refresh.Save(ctx, "old-token", "u1", "t1", "app1", "s1", 0, oldIssuedAt, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := writeSide.Revoke(ctx, platformcred.Scope{
		TenantID: "t1", UserID: "u1", SessionID: "s1",
		Target: platformcred.TargetSession, Reason: platformcred.ReasonLogout,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := rotateForTest(ctx, refresh, "old-token"); err == nil {
		t.Fatal("session-scoped revocation must block rotation of its linked refresh token")
	}
}

// TestScopedRevokeDoesNotAffectOtherSession：会话范围不得扩大为账号范围。
func TestScopedRevokeDoesNotAffectOtherSession(t *testing.T) {
	ctx := flowTestContext("t1", "app1")
	readSide := oidc.NewMemoryRevocationStore()
	writeSide := platformcred.New(sinkForTest{store: readSide}, nil, time.Hour)
	refresh := newRefreshStoreForTest(readSide, writeSide)

	if err := writeSide.Revoke(ctx, platformcred.Scope{
		TenantID: "t1", UserID: "u1", SessionID: "phone-session",
		Target: platformcred.TargetSession, Reason: platformcred.ReasonLogout,
	}); err != nil {
		t.Fatal(err)
	}
	if err := refresh.Save(ctx, "fresh-token", "u1", "t1", "app1", "s1", 0, time.Now().Unix(), time.Hour); err != nil {
		t.Fatal(err)
	}
	newToken, err := rotateForTest(ctx, refresh, "fresh-token")
	if err != nil {
		t.Fatalf("independent session must remain usable: %v", err)
	}
	if newToken == "" {
		t.Fatal("rotation must return a new token")
	}
}

// errRevocationReader 模拟撤销状态查询故障。
type errRevocationReader struct{}

func (errRevocationReader) IsRevoked(context.Context, oidc.TokenClaims) (bool, error) {
	return false, errors.New("redis down")
}

func TestRefreshRevocationReaderErrorIs503(t *testing.T) {
	ctx := flowTestContext("t1", "app1")
	refresh := newRefreshStoreForTest(errRevocationReader{}, nil)
	if err := refresh.Save(ctx, "tok", "u1", "t1", "app1", "s1", 0, time.Now().Unix(), time.Hour); err != nil {
		t.Fatal(err)
	}
	_, err := rotateForTest(ctx, refresh, "tok")
	api, ok := err.(*response.APIError)
	if !ok || api.HTTPStatus != http.StatusServiceUnavailable || api.Code != response.CodeStateUnavailable {
		t.Fatalf("revocation lookup failure must be 503, got %T: %v", err, err)
	}
}

func TestRefreshNilRevocationReaderIs503(t *testing.T) {
	ctx := flowTestContext("t1", "app1")
	refresh := newRefreshStoreForTest(nil, nil)
	if err := refresh.Save(ctx, "tok", "u1", "t1", "app1", "s1", 0, time.Now().Unix(), time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := rotateForTest(ctx, refresh, "tok"); err == nil {
		t.Fatal("missing revocation reader must fail closed")
	}
}

// errSubjectRevocation 模拟重放路径上 C3 写入失败。
type errSubjectRevocation struct{}

func (errSubjectRevocation) Revoke(_ context.Context, scope platformcred.Scope) error {
	return platformcred.UnavailableError(scope, platformcred.StepRevokeFamily, errors.New("redis down"))
}

func TestRefreshReplayRevocationFailureIs503(t *testing.T) {
	ctx := flowTestContext("t1", "app1")
	readSide := oidc.NewMemoryRevocationStore()
	refresh := newRefreshStoreForTest(readSide, errSubjectRevocation{})
	if err := refresh.Save(ctx, "tok", "u1", "t1", "app1", "s1", 0, time.Now().Unix(), time.Hour); err != nil {
		t.Fatal(err)
	}
	// 首次轮换无 marker，正常成功。
	if _, err := rotateForTest(ctx, refresh, "tok"); err != nil {
		t.Fatalf("first rotation should succeed: %v", err)
	}
	// 重放 used 标记 -> C3 写入失败 -> 503，绝不降级放行。
	_, err := rotateForTest(ctx, refresh, "tok")
	api, ok := err.(*response.APIError)
	if !ok || api.HTTPStatus != http.StatusServiceUnavailable || api.Code != response.CodeStateUnavailable {
		t.Fatalf("replay revocation failure must be 503, got %T: %v", err, err)
	}
}

// TestFlowRefreshPreserves503 保证 503 在 Flow 层不被 %w 包装降级成 500。
func TestFlowRefreshPreserves503(t *testing.T) {
	ctx := flowTestContext("t1", "app1")
	km := oidc.NewKeyManager("issuer", oidc.NewTestGate(nil, nil, nil, ""))
	if _, err := km.GenerateKey(""); err != nil {
		t.Fatal(err)
	}
	refresh := newRefreshStoreForTest(errRevocationReader{}, nil)
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), refresh, km, tenantadmission.NewStubAdmission(), flowTestClients{})
	if err := refresh.Save(ctx, "tok", "u1", "t1", "app1", "s1", 0, time.Now().Unix(), time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := flow.Refresh(ctx, "tok"); err != nil {
		api, ok := err.(*response.APIError)
		if !ok || api.HTTPStatus != http.StatusServiceUnavailable || api.Code != response.CodeStateUnavailable {
			t.Fatalf("Flow.Refresh must preserve exact 503 APIError, got %T: %v", err, err)
		}
		return
	}
	t.Fatal("Flow.Refresh must fail closed when revocation lookup fails")
}

// TestExplicitRevokeBlocksRotationAndIsIdempotent 覆盖 RFC 7009 单 Token 撤销：
// 撤销后该 refresh token 不能再轮换出任何新凭据，重复撤销不改变结果，
// 且不会连带撤销其他 token（范围不扩大到 family/账号）。
func TestExplicitRevokeBlocksRotationAndIsIdempotent(t *testing.T) {
	ctx := flowTestContext("t1", "app1")
	refresh := oidc.NewMemoryRefreshStore()
	if err := refresh.Save(ctx, "rt-revoke", "u1", "t1", "app1", "s1", 1, time.Now().Unix(), time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := refresh.Save(ctx, "rt-sibling", "u1", "t1", "app1", "s1", 1, time.Now().Unix(), time.Hour); err != nil {
		t.Fatal(err)
	}

	changed, err := refresh.Revoke(ctx, "rt-revoke")
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if !changed {
		t.Fatal("first revoke must report a state change")
	}
	if _, err := rotateForTest(ctx, refresh, "rt-revoke"); !errors.Is(err, oidc.ErrRefreshInvalid) {
		t.Fatalf("rotation after explicit revoke err = %v, want ErrRefreshInvalid", err)
	}

	// 幂等：第二次撤销既不报错，也不再声称刚撤销。
	changed, err = refresh.Revoke(ctx, "rt-revoke")
	if err != nil {
		t.Fatalf("second revoke: %v", err)
	}
	if changed {
		t.Fatal("second revoke must not report a state change")
	}

	// 单 Token 范围：同会话的其他 refresh token 仍然可用。
	if _, err := rotateForTest(ctx, refresh, "rt-sibling"); err != nil {
		t.Fatalf("sibling refresh token must remain usable: %v", err)
	}
}

// TestExplicitRevokeSurvivesMissingRecord 覆盖「撤销一个已过期/不存在的 token」：
// 端点仍然成功（幂等），并写入短 TTL 标记防止旧 token 被重建后使用。
func TestExplicitRevokeSurvivesMissingRecord(t *testing.T) {
	ctx := flowTestContext("t1", "app1")
	refresh := oidc.NewMemoryRefreshStore()

	changed, err := refresh.Revoke(ctx, "never-issued")
	if err != nil {
		t.Fatalf("revoke missing token: %v", err)
	}
	if !changed {
		t.Fatal("revoking a missing token must write the marker and report a change")
	}
	changed, err = refresh.Revoke(ctx, "never-issued")
	if err != nil || changed {
		t.Fatalf("repeat revoke = (%v, %v), want (false, nil)", changed, err)
	}
}

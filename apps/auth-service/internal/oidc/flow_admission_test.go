package oidc_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// countingCodeStore 记录 Save 调用次数，用于证明准入拒绝时不会写入授权码。
type countingCodeStore struct {
	oidc.CodeStore
	saves int
}

func (s *countingCodeStore) Save(ctx context.Context, code string, req oidc.AuthRequest, userID string, ttl time.Duration) error {
	s.saves++
	return s.CodeStore.Save(ctx, code, req, userID, ttl)
}

// TestAuthorizeFailsClosedOnAdmission 守护纵深防御：即使调用方绕过 handler，
// Flow.Authorize 自身也必须准入；拒绝时返回精确 *APIError 且不保存授权码。
func TestAuthorizeFailsClosedOnAdmission(t *testing.T) {
	ctx := flowTestContext("t_1", "app1")
	codes := &countingCodeStore{CodeStore: oidc.NewMemoryCodeStore()}
	stub := tenantadmission.NewStubAdmission()
	stub.SetErr(tenantadmission.RegionDenial())
	flow := oidc.NewFlow(codes, oidc.NewMemoryRefreshStore(), newSigningKeys(t, nil), stub, flowTestClients{})

	verifier, _ := oidc.GenerateCodeVerifier()
	req := oidc.AuthRequest{Scope: "openid profile",
		ClientID: "app1", RedirectURI: "https://app.com/cb", ResponseType: "code",
		CodeChallengeMethod: "S256", CodeChallenge: oidc.CodeChallenge(verifier), TenantID: "t_1",
	}
	url, err := flow.Authorize(ctx, req, "u1")
	api, ok := err.(*response.APIError)
	if !ok || api.Code != response.CodeForbidden {
		t.Fatalf("expected precise FORBIDDEN, got %T %v", err, err)
	}
	if url != "" {
		t.Fatalf("denied authorize must not return a redirect url, got %q", url)
	}
	if codes.saves != 0 {
		t.Fatalf("denied authorize saved %d codes, want 0", codes.saves)
	}
	if stub.CallCount() != 1 {
		t.Fatalf("admission calls = %d, want 1", stub.CallCount())
	}
}

// TestExchangePreservesStateUnavailableAPIError 守护 C5a3：
// 授权码存储不可用（503）必须以精确 *response.APIError 传出，
// 被 %w 包装后 response.Fail 会把它降级成 500。
func TestExchangePreservesStateUnavailableAPIError(t *testing.T) {
	ctx := flowTestContext("t_1", "app1")
	flow := oidc.NewFlow(oidc.NewCodeStore(nil), oidc.NewMemoryRefreshStore(),
		newSigningKeys(t, nil), tenantadmission.NewStubAdmission(), flowTestClients{})

	_, err := flow.Exchange(ctx, "any-code", "any-verifier", "app1", "https://app.com/cb")
	api, ok := err.(*response.APIError)
	if !ok || api.Code != response.CodeStateUnavailable {
		t.Fatalf("code store 503 must stay *response.APIError, got %T %v", err, err)
	}
	if api.HTTPStatus != 503 {
		t.Fatalf("status = %d, want 503", api.HTTPStatus)
	}
}

// TestFlowCarriesAdmittedPolicyVersion 守护 C10b：签发与 refresh 记录使用同一个
// 已准入 policy_version，不再恒为 0；刷新轮换后仍保持该值。
func TestFlowCarriesAdmittedPolicyVersion(t *testing.T) {
	ctx := flowTestContext("t_1", "app1")
	km := newSigningKeys(t, nil)
	stub := tenantadmission.NewStubAdmission()
	stub.SetAdmitted(tenantadmission.NewAdmission(domain.DefaultTenantConfig(), "cn-north-1", 7))
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(), km, stub, flowTestClients{})

	verifier, _ := oidc.GenerateCodeVerifier()
	req := oidc.AuthRequest{Scope: "openid profile",
		ClientID: "app1", RedirectURI: "https://app.com/cb", ResponseType: "code",
		CodeChallengeMethod: "S256", CodeChallenge: oidc.CodeChallenge(verifier), TenantID: "t_1",
	}
	url, err := flow.Authorize(ctx, req, "u1")
	if err != nil {
		t.Fatal(err)
	}
	code := strings.Split(strings.Split(url, "code=")[1], "&")[0]
	tokens, err := flow.Exchange(ctx, code, verifier, "app1", "https://app.com/cb")
	if err != nil {
		t.Fatal(err)
	}
	access, err := km.VerifyToken(ctx, tokens.AccessToken)
	if err != nil || access.PolicyVersion != 7 {
		t.Fatalf("access pv = %+v, err = %v, want 7", access, err)
	}
	idToken, err := km.VerifyIDToken(ctx, tokens.IDToken, "app1")
	if err != nil || idToken.PolicyVersion != 7 {
		t.Fatalf("id_token pv = %+v, err = %v, want 7", idToken, err)
	}

	rotated, err := flow.Refresh(ctx, tokens.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	access, err = km.VerifyToken(ctx, rotated.AccessToken)
	if err != nil || access.PolicyVersion != 7 {
		t.Fatalf("refreshed access pv = %+v, err = %v, want 7", access, err)
	}
}

// TestRefreshInvalidTokenReturns401 凭证失效（不存在/过期/撤销/重放）必须返回
// 401 CodeUnauthorized——SDK 据此清本地 token 并重新登录；
// 不能是 500/Internal（会被误判为服务故障而反复重试）。
func TestRefreshInvalidTokenReturns401(t *testing.T) {
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(),
		newSigningKeys(t, nil), tenantadmission.NewStubAdmission(), flowTestClients{})
	_, err := flow.Refresh(flowTestContext("t_1", "app1"), "absent-refresh-token")
	if err == nil {
		t.Fatal("refresh with absent token must fail")
	}
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %v (%T), want *response.APIError", err, err)
	}
	if apiErr.Code != response.CodeUnauthorized || apiErr.HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("code = %s / status = %d, want UNAUTHORIZED/401", apiErr.Code, apiErr.HTTPStatus)
	}
}

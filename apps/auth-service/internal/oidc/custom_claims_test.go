package oidc_test

import (
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func TestSignAndVerifyCustomClaims(t *testing.T) {
	ctx := flowTestContext("t_1", "app1")
	km := newSigningKeys(t, nil)
	token, err := km.Sign(oidc.TokenClaims{
		Subject: "u1", Audience: "app1", TenantID: "t_1",
		Custom: map[string]string{"department": "sales", "tier": "gold"},
	}, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := km.VerifyToken(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Custom["department"] != "sales" || claims.Custom["tier"] != "gold" {
		t.Fatalf("custom claims = %+v", claims.Custom)
	}
}

// TestFlowInjectsTenantCustomClaims 证明自定义声明来自同一条准入 seam：
// ClaimsProvider 第二读取入口已移除。
func TestFlowInjectsTenantCustomClaims(t *testing.T) {
	ctx := flowTestContext("t_1", "app1")
	km := newSigningKeys(t, nil)
	stub := tenantadmission.NewStubAdmission()
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.CustomClaims = map[string]string{"department": "sales"}
	stub.SetAdmitted(tenantadmission.NewAdmission(cfg, "cn-north-1", 4))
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
	claims, err := km.VerifyToken(ctx, tokens.AccessToken)
	if err != nil || claims.Custom["department"] != "sales" {
		t.Fatalf("access claims = %+v, err = %v", claims, err)
	}
	claims, err = km.VerifyIDToken(ctx, tokens.IDToken, "app1")
	if err != nil || claims.Custom["department"] != "sales" {
		t.Fatalf("id claims = %+v, err = %v", claims, err)
	}
	// Authorize 与 Exchange 各自准入一次（Flow 自身也做纵深防御）。
	if stub.CallCount() != 2 {
		t.Fatalf("admission calls = %d, want 2", stub.CallCount())
	}
}

// TestFlowDeniesCrossRegionBeforeSigning 证明跨区租户既拿不到授权码，也拿不到任何 token。
func TestFlowDeniesCrossRegionBeforeSigning(t *testing.T) {
	ctx := flowTestContext("t_1", "app1")
	km := newSigningKeys(t, nil)
	stub := tenantadmission.NewStubAdmission()
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(), km, stub, flowTestClients{})

	verifier, _ := oidc.GenerateCodeVerifier()
	req := oidc.AuthRequest{Scope: "openid profile",
		ClientID: "app1", RedirectURI: "https://app.com/cb", ResponseType: "code",
		CodeChallengeMethod: "S256", CodeChallenge: oidc.CodeChallenge(verifier), TenantID: "t_1",
	}
	// 第一步：Authorize 自身准入失败（纵深防御），不写授权码。
	stub.SetErr(tenantadmission.RegionDenial())
	url, err := flow.Authorize(ctx, req, "u1")
	api, ok := err.(*response.APIError)
	if !ok || api.Code != response.CodeForbidden || url != "" {
		t.Fatalf("expected forbidden without code, got %q %v", url, err)
	}
	if stub.CallCount() != 1 {
		t.Fatalf("admission calls = %d, want 1", stub.CallCount())
	}

	// 第二步：先放行拿到授权码，再在 Exchange 前拒绝，仍不得签发 token。
	stub.SetErr(nil)
	url, err = flow.Authorize(ctx, req, "u1")
	if err != nil {
		t.Fatal(err)
	}
	code := strings.Split(strings.Split(url, "code=")[1], "&")[0]
	stub.SetErr(tenantadmission.RegionDenial())
	tokens, err := flow.Exchange(ctx, code, verifier, "app1", "https://app.com/cb")
	api, ok = err.(*response.APIError)
	if !ok || api.Code != response.CodeForbidden || tokens != nil {
		t.Fatalf("expected forbidden without tokens, got %+v %v", tokens, err)
	}
	if stub.CallCount() != 3 {
		t.Fatalf("admission calls = %d, want 3", stub.CallCount())
	}
}

// TestFlowRefreshDeniedByAdmission 刷新路径同样不可绕过准入。
func TestFlowRefreshDeniedByAdmission(t *testing.T) {
	ctx := flowTestContext("t_1", "app1")
	km := newSigningKeys(t, nil)
	refresh := oidc.NewMemoryRefreshStore()
	if err := refresh.Save(ctx, "old-token", "u1", "t_1", "app1", "", 1, time.Now().Unix(), time.Hour); err != nil {
		t.Fatal(err)
	}
	stub := tenantadmission.NewStubAdmission()
	stub.SetErr(tenantadmission.UnavailableDenial())
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), refresh, km, stub, flowTestClients{})

	tokens, err := flow.Refresh(ctx, "old-token")
	api, ok := err.(*response.APIError)
	if !ok || api.Code != tenantadmission.CodeStateUnavailable || tokens != nil {
		t.Fatalf("expected unavailable without tokens, got %+v %v", tokens, err)
	}
	if stub.CallCount() != 1 {
		t.Fatalf("admission calls = %d, want 1", stub.CallCount())
	}
}

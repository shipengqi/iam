package oidc_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func TestSignAndVerifyCustomClaims(t *testing.T) {
	ctx := context.Background()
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
	ctx := context.Background()
	km := newSigningKeys(t, nil)
	stub := tenantadmission.NewStubAdmission()
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.CustomClaims = map[string]string{"department": "sales"}
	stub.SetAdmitted(tenantadmission.NewAdmission(cfg, "cn-north-1", 4))
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(), km)
	flow.SetAdmission(stub)

	verifier, _ := oidc.GenerateCodeVerifier()
	req := oidc.AuthRequest{
		ClientID: "app1", RedirectURI: "https://app.com/cb", ResponseType: "code",
		CodeChallenge: oidc.CodeChallenge(verifier), TenantID: "t_1",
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
	claims, err = km.VerifyToken(ctx, tokens.IDToken)
	if err != nil || claims.Custom["department"] != "sales" {
		t.Fatalf("id claims = %+v, err = %v", claims, err)
	}
	if stub.CallCount() != 1 {
		t.Fatalf("admission calls = %d, want 1", stub.CallCount())
	}
}

// TestFlowDeniesCrossRegionBeforeSigning 证明跨区租户不会得到任何 token。
func TestFlowDeniesCrossRegionBeforeSigning(t *testing.T) {
	ctx := context.Background()
	km := newSigningKeys(t, nil)
	stub := tenantadmission.NewStubAdmission()
	stub.SetErr(tenantadmission.RegionDenial())
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(), km)
	flow.SetAdmission(stub)

	verifier, _ := oidc.GenerateCodeVerifier()
	req := oidc.AuthRequest{
		ClientID: "app1", RedirectURI: "https://app.com/cb", ResponseType: "code",
		CodeChallenge: oidc.CodeChallenge(verifier), TenantID: "t_1",
	}
	url, err := flow.Authorize(ctx, req, "u1")
	if err != nil {
		t.Fatal(err)
	}
	code := strings.Split(strings.Split(url, "code=")[1], "&")[0]
	tokens, err := flow.Exchange(ctx, code, verifier, "app1", "https://app.com/cb")
	api, ok := err.(*response.APIError)
	if !ok || api.Code != response.CodeForbidden || tokens != nil {
		t.Fatalf("expected forbidden without tokens, got %+v %v", tokens, err)
	}
	if stub.CallCount() != 1 {
		t.Fatalf("admission calls = %d, want 1", stub.CallCount())
	}
}

// TestFlowRefreshDeniedByAdmission 刷新路径同样不可绕过准入。
func TestFlowRefreshDeniedByAdmission(t *testing.T) {
	ctx := context.Background()
	km := newSigningKeys(t, nil)
	refresh := oidc.NewMemoryRefreshStore()
	if err := refresh.Save(ctx, "old-token", "u1", "t_1", "app1", "", 1, time.Now().Unix(), time.Hour); err != nil {
		t.Fatal(err)
	}
	stub := tenantadmission.NewStubAdmission()
	stub.SetErr(tenantadmission.UnavailableDenial())
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), refresh, km)
	flow.SetAdmission(stub)

	tokens, err := flow.Refresh(ctx, "old-token")
	api, ok := err.(*response.APIError)
	if !ok || api.Code != tenantadmission.CodeStateUnavailable || tokens != nil {
		t.Fatalf("expected unavailable without tokens, got %+v %v", tokens, err)
	}
	if stub.CallCount() != 1 {
		t.Fatalf("admission calls = %d, want 1", stub.CallCount())
	}
}

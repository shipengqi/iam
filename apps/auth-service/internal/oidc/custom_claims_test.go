package oidc_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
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

type staticClaimsProvider struct {
	calls int
}

func (p *staticClaimsProvider) CustomClaims(context.Context, string) (map[string]string, error) {
	p.calls++
	return map[string]string{"department": "sales"}, nil
}

func TestFlowInjectsTenantCustomClaims(t *testing.T) {
	ctx := context.Background()
	km := newSigningKeys(t, nil)
	provider := &staticClaimsProvider{}
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(), km)
	flow.SetClaimsProvider(provider)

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
	if provider.calls != 1 {
		t.Fatalf("provider calls = %d, want 1", provider.calls)
	}
}

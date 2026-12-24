package oidc_test

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
)

func TestDPoPJKTBindsToAccessToken(t *testing.T) {
	km := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	km.GenerateKey("t1")
	flow := oidc.NewFlow(nil, nil, km, tenantadmission.NewStubAdmission(), serviceClients{})
	const jkt = "test-jkt-thumbprint"

	ctx := oidc.WithClientAuthentication(context.Background(), "t1", "sa", "client_secret_basic", "sa.secret")
	ctx = oidc.WithDPoP(ctx, jkt)
	tokens, err := flow.ClientCredentials(ctx, "t1", "sa", "billing.read", oidc.UserinfoAudience)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	claims, err := km.VerifyAccessToken(context.Background(), tokens.AccessToken, oidc.UserinfoAudience)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if claims.CNFJKT != jkt {
		t.Fatalf("cnf jkt = %q, want %q", claims.CNFJKT, jkt)
	}
	// RFC 9449 §5：绑定 token 必须以 DPoP 交付，客户端才会附带持有证明。
	if tokens.TokenType != "DPoP" {
		t.Fatalf("token_type = %q, want DPoP", tokens.TokenType)
	}

	// 不带 DPoP 上下文签发的 token 必须没有 cnf，保持 bearer 语义。
	ctx2 := oidc.WithClientAuthentication(context.Background(), "t1", "sa", "client_secret_basic", "sa.secret")
	tokens2, err := flow.ClientCredentials(ctx2, "t1", "sa", "billing.read", oidc.UserinfoAudience)
	if err != nil {
		t.Fatalf("issue bearer: %v", err)
	}
	claims2, err := km.VerifyAccessToken(context.Background(), tokens2.AccessToken, oidc.UserinfoAudience)
	if err != nil {
		t.Fatalf("verify bearer: %v", err)
	}
	if claims2.CNFJKT != "" {
		t.Fatalf("bearer token must not have cnf, got %q", claims2.CNFJKT)
	}
	if tokens2.TokenType != "Bearer" {
		t.Fatalf("token_type = %q, want Bearer", tokens2.TokenType)
	}
}

type dpopPublicClients struct{}

func (dpopPublicClients) GetByClientID(_ context.Context, tenantID, clientID string) (*oidc.Client, error) {
	return &oidc.Client{
		TenantID:                tenantID,
		ClientID:                clientID,
		Status:                  "active",
		ClientType:              "public",
		TokenEndpointAuthMethod: "none",
		RedirectURIs:            []string{"https://app.example.com/cb"},
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		Scopes:                  []string{"openid", "profile"},
		ResourceAudiences:       []string{oidc.UserinfoAudience},
	}, nil
}

// 回归（RFC 9449 §5）：DPoP 绑定的 refresh token 不得无 DPoP 降级为 Bearer，也不得换绑其他公钥。
func TestDPoPRefreshRequiresMatchingKeyBinding(t *testing.T) {
	km := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	km.GenerateKey("t1")
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(), km,
		tenantadmission.NewStubAdmission(), dpopPublicClients{})

	verifier, err := oidc.GenerateCodeVerifier()
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	cbURL, err := flow.Authorize(context.Background(), oidc.AuthRequest{
		TenantID: "t1", ClientID: "spa", RedirectURI: "https://app.example.com/cb",
		ResponseType: "code", Scope: "openid profile", State: "s1",
		CodeChallenge: oidc.CodeChallenge(verifier), CodeChallengeMethod: "S256",
		Resource: oidc.UserinfoAudience, Methods: []string{"pwd", "otp"},
	}, "u1")
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	parsed, _ := url.Parse(cbURL)
	code := parsed.Query().Get("code")

	const boundJKT = "jkt-key-original"
	exchangeCtx := oidc.WithClientAuthentication(context.Background(), "t1", "spa", "none", "")
	exchangeCtx = oidc.WithDPoP(exchangeCtx, boundJKT)
	tokens, err := flow.Exchange(exchangeCtx, code, verifier, "spa", "https://app.example.com/cb")
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if tokens.TokenType != "DPoP" || tokens.RefreshToken == "" {
		t.Fatalf("unexpected exchange tokens: %+v", tokens)
	}

	// 1) 无 DPoP 头尝试降级为 Bearer：必须拒绝且不消费旧 refresh token。
	noDPoPCtx := oidc.WithClientAuthentication(context.Background(), "t1", "spa", "none", "")
	if _, err := flow.Refresh(noDPoPCtx, tokens.RefreshToken); err == nil {
		t.Fatal("expected refresh without DPoP proof to be rejected")
	} else {
		var oauthErr *oidc.OAuthError
		if !errors.As(err, &oauthErr) || oauthErr.Code != "invalid_dpop_proof" {
			t.Fatalf("expected invalid_dpop_proof, got %v", err)
		}
	}

	// 2) 使用另一把 DPoP 公钥尝试换绑：必须拒绝。
	wrongKeyCtx := oidc.WithDPoP(noDPoPCtx, "jkt-key-attacker")
	if _, err := flow.Refresh(wrongKeyCtx, tokens.RefreshToken); err == nil {
		t.Fatal("expected refresh with mismatched DPoP key to be rejected")
	} else {
		var oauthErr *oidc.OAuthError
		if !errors.As(err, &oauthErr) || oauthErr.Code != "invalid_dpop_proof" {
			t.Fatalf("expected invalid_dpop_proof, got %v", err)
		}
	}

	// 3) 使用原公钥刷新：成功并保持 DPoP 绑定到新 access 与新 refresh。
	goodCtx := oidc.WithDPoP(noDPoPCtx, boundJKT)
	refreshed, err := flow.Refresh(goodCtx, tokens.RefreshToken)
	if err != nil {
		t.Fatalf("refresh with matching DPoP key: %v", err)
	}
	if refreshed.TokenType != "DPoP" {
		t.Fatalf("refreshed token_type = %q, want DPoP", refreshed.TokenType)
	}
	claims, err := km.VerifyAccessToken(context.Background(), refreshed.AccessToken, oidc.UserinfoAudience)
	if err != nil || claims.CNFJKT != boundJKT {
		t.Fatalf("refreshed claims = %+v, err = %v", claims, err)
	}
	// 新轮换出来的 refresh token 仍须携带同一 DPoP 绑定。
	if _, err := flow.Refresh(noDPoPCtx, refreshed.RefreshToken); err == nil {
		t.Fatal("rotated refresh token lost its DPoP binding")
	}
}

// 回归：仅 UP（UserVerified=false）的独立 WebAuthn 断言是单因子，不得签发 acr=urn:iam:acr:mfa。
func TestACRDerivationRequiresRealMultiFactor(t *testing.T) {
	km := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	km.GenerateKey("t1")

	cases := []struct {
		name    string
		amr     []string
		uv      bool
		wantACR string
	}{
		{"password only", []string{"pwd"}, false, ""},
		{"up-only webauthn is single-factor", []string{"webauthn"}, false, ""},
		{"uv passkey is mfa", []string{"webauthn"}, true, "urn:iam:acr:mfa"},
		{"pwd + otp is mfa", []string{"pwd", "otp"}, false, "urn:iam:acr:mfa"},
		{"pwd + up webauthn is mfa", []string{"pwd", "webauthn"}, false, "urn:iam:acr:mfa"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tok, err := km.Sign(oidc.TokenClaims{
				Subject: "u1", TenantID: "t1", Audience: oidc.UserinfoAudience, Purpose: "access",
				AMR: tc.amr, UserVerified: tc.uv,
			}, time.Minute)
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			claims, err := km.VerifyAccessToken(context.Background(), tok, oidc.UserinfoAudience)
			if err != nil {
				t.Fatalf("verify: %v", err)
			}
			if claims.ACR != tc.wantACR {
				t.Fatalf("acr = %q, want %q", claims.ACR, tc.wantACR)
			}
		})
	}
}

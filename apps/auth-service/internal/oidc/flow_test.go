package oidc_test

import (
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
)

func TestPKCE(t *testing.T) {
	verifier, err := oidc.GenerateCodeVerifier()
	if err != nil {
		t.Fatal(err)
	}
	if len(verifier) != 43 {
		t.Fatalf("verifier length = %d", len(verifier))
	}
	challenge := oidc.CodeChallenge(verifier)
	if len(challenge) != 43 {
		t.Fatalf("challenge length = %d", len(challenge))
	}
	if !oidc.VerifyPKCE(verifier, challenge) {
		t.Fatal("valid PKCE should verify")
	}
	if oidc.VerifyPKCE("wrong-verifier", challenge) {
		t.Fatal("wrong verifier should fail")
	}
}

func TestAuthRequestValidation(t *testing.T) {
	valid := oidc.AuthRequest{Scope: "openid profile",
		ClientID: "app1", RedirectURI: "https://app.com/cb",
		ResponseType: "code", CodeChallengeMethod: "S256", CodeChallenge: strings.Repeat("a", 43),
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}
	invalid := valid
	invalid.ClientID = ""
	if err := invalid.Validate(); err == nil {
		t.Fatal("missing client_id should fail")
	}
	invalid = valid
	invalid.ResponseType = "token"
	if err := invalid.Validate(); err == nil {
		t.Fatal("unsupported response_type should fail")
	}
	invalid = valid
	invalid.CodeChallenge = "short"
	if err := invalid.Validate(); err == nil {
		t.Fatal("short code_challenge should fail")
	}
}

func TestAuthorizeAndExchange(t *testing.T) {
	ctx := flowTestContext("t_1", "app1")
	km := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	km.GenerateKey("")
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(), km, tenantadmission.NewStubAdmission(), flowTestClients{})

	verifier, _ := oidc.GenerateCodeVerifier()
	req := oidc.AuthRequest{
		ClientID: "app1", RedirectURI: "https://app.com/cb", ResponseType: "code",
		CodeChallengeMethod: "S256", CodeChallenge: oidc.CodeChallenge(verifier), State: "xyz", TenantID: "t_1", Scope: "openid profile",
	}
	url, err := flow.Authorize(ctx, req, "u1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(url, "code=") || !strings.Contains(url, "state=xyz") {
		t.Fatalf("redirect url = %q", url)
	}

	// 从 URL 提取 code
	code := strings.Split(strings.Split(url, "code=")[1], "&")[0]
	tokens, err := flow.Exchange(ctx, code, verifier, "app1", "https://app.com/cb")
	if err != nil {
		t.Fatal(err)
	}
	if tokens.AccessToken == "" || tokens.IDToken == "" || tokens.RefreshToken == "" {
		t.Fatalf("tokens = %+v", tokens)
	}
	if tokens.TokenType != "Bearer" || tokens.ExpiresIn != 900 {
		t.Fatalf("token meta = %+v", tokens)
	}

	// 授权码一次性
	if _, err := flow.Exchange(ctx, code, verifier, "app1", "https://app.com/cb"); err == nil {
		t.Fatal("code should be single-use")
	}
}

func TestExchangeRejectsWrongPKCE(t *testing.T) {
	ctx := flowTestContext("t_1", "app1")
	km := oidc.NewKeyManager("issuer", oidc.NewTestGate(nil, nil, nil, ""))
	km.GenerateKey("")
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(), km, tenantadmission.NewStubAdmission(), flowTestClients{})

	verifier, _ := oidc.GenerateCodeVerifier()
	req := oidc.AuthRequest{Scope: "openid profile",
		ClientID: "app1", RedirectURI: "https://app.com/cb", ResponseType: "code",
		CodeChallengeMethod: "S256", CodeChallenge: oidc.CodeChallenge(verifier), TenantID: "t_1",
	}
	url, _ := flow.Authorize(ctx, req, "u1")
	code := strings.Split(url, "code=")[1]

	wrongVerifier, _ := oidc.GenerateCodeVerifier()
	if _, err := flow.Exchange(ctx, code, wrongVerifier, "app1", "https://app.com/cb"); err == nil {
		t.Fatal("wrong PKCE verifier should fail")
	}
}

func TestExchangeRejectsClientMismatch(t *testing.T) {
	ctx := flowTestContext("t_1", "app1")
	km := oidc.NewKeyManager("issuer", oidc.NewTestGate(nil, nil, nil, ""))
	km.GenerateKey("")
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(), km, tenantadmission.NewStubAdmission(), flowTestClients{})

	verifier, _ := oidc.GenerateCodeVerifier()
	req := oidc.AuthRequest{Scope: "openid profile",
		ClientID: "app1", RedirectURI: "https://app.com/cb", ResponseType: "code",
		CodeChallengeMethod: "S256", CodeChallenge: oidc.CodeChallenge(verifier), TenantID: "t_1",
	}
	url, _ := flow.Authorize(ctx, req, "u1")
	code := strings.Split(url, "code=")[1]

	if _, err := flow.Exchange(ctx, code, verifier, "evil-app", "https://app.com/cb"); err == nil {
		t.Fatal("client mismatch should fail")
	}
}

func TestRefreshRotation(t *testing.T) {
	ctx := flowTestContext("t_1", "app1")
	km := oidc.NewKeyManager("issuer", oidc.NewTestGate(nil, nil, nil, ""))
	km.GenerateKey("")
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(), km, tenantadmission.NewStubAdmission(), flowTestClients{})

	verifier, _ := oidc.GenerateCodeVerifier()
	req := oidc.AuthRequest{Scope: "openid profile",
		ClientID: "app1", RedirectURI: "https://app.com/cb", ResponseType: "code",
		CodeChallengeMethod: "S256", CodeChallenge: oidc.CodeChallenge(verifier), TenantID: "t_1",
	}
	url, _ := flow.Authorize(ctx, req, "u1")
	code := strings.Split(url, "code=")[1]
	tokens, err := flow.Exchange(ctx, code, verifier, "app1", "https://app.com/cb")
	if err != nil {
		t.Fatal(err)
	}

	// 第一次 refresh 成功
	rotated, err := flow.Refresh(ctx, tokens.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if rotated.RefreshToken == tokens.RefreshToken {
		t.Fatal("refresh token should rotate")
	}
	if rotated.AccessToken == "" {
		t.Fatal("missing access token")
	}

	// 重放旧 token 应失败并撤销整个家族
	if _, err := flow.Refresh(ctx, tokens.RefreshToken); err == nil {
		t.Fatal("replay should fail")
	}
	// 轮换后的 token 也应被撤销
	if _, err := flow.Refresh(ctx, rotated.RefreshToken); err == nil {
		t.Fatal("token family should be revoked after replay")
	}
}

// TestNoncePropagatesToIDToken OIDC 规范要求：authorize 请求带 nonce 时，
// ID Token 必须原样回传，供客户端防重放。access token 不带 nonce。
func TestNoncePropagatesToIDToken(t *testing.T) {
	ctx := flowTestContext("t_1", "app1")
	km := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	if _, err := km.GenerateKey(""); err != nil {
		t.Fatal(err)
	}
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(), km, tenantadmission.NewStubAdmission(), flowTestClients{})
	verifier, _ := oidc.GenerateCodeVerifier()
	req := oidc.AuthRequest{
		ClientID: "app1", RedirectURI: "https://app.com/cb", ResponseType: "code",
		CodeChallengeMethod: "S256", CodeChallenge: oidc.CodeChallenge(verifier), State: "s", Nonce: "n_abc123",
		TenantID: "t_1", Scope: "openid",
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

	idClaims, err := km.VerifyIDToken(ctx, tokens.IDToken, "app1")
	if err != nil {
		t.Fatal(err)
	}
	if idClaims.Nonce != "n_abc123" {
		t.Fatalf("ID Token nonce = %q, want n_abc123", idClaims.Nonce)
	}
	accessClaims, err := km.VerifyToken(ctx, tokens.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if accessClaims.Nonce != "" {
		t.Fatalf("access token must not carry nonce, got %q", accessClaims.Nonce)
	}
}

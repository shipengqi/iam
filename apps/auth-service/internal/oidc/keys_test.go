package oidc_test

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
)

func TestGenerateKeyAndJWKS(t *testing.T) {
	km := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	kid, err := km.GenerateKey("")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(kid, "k_") {
		t.Fatalf("kid = %q", kid)
	}
	data, err := km.JWKS("")
	if err != nil {
		t.Fatal(err)
	}
	var jwks struct {
		Keys []struct {
			Kty string `json:"kty"`
			Use string `json:"use"`
			Alg string `json:"alg"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(data, &jwks); err != nil {
		t.Fatal(err)
	}
	if len(jwks.Keys) != 1 {
		t.Fatalf("keys = %d", len(jwks.Keys))
	}
	k := jwks.Keys[0]
	if k.Kty != "RSA" || k.Use != "sig" || k.Alg != "RS256" || k.Kid != kid {
		t.Fatalf("key = %+v", k)
	}
	if k.N == "" || k.E == "" {
		t.Fatal("missing n/e")
	}
	// 验证 e 可解码
	if _, err := base64.RawURLEncoding.DecodeString(k.E); err != nil {
		t.Fatalf("invalid e: %v", err)
	}
}

func TestSignAndVerify(t *testing.T) {
	km := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	km.GenerateKey("")

	token, err := km.Sign(oidc.TokenClaims{
		Subject: "u1", Audience: "app1", TenantID: "t_1", Roles: []string{"admin"},
	}, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("JWT parts = %d", len(parts))
	}

	// 用 JWKS 公钥验签
	var header struct {
		Kid string `json:"kid"`
	}
	hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
	json.Unmarshal(hb, &header)
	pub, ok := km.GetKey(header.Kid)
	if !ok {
		t.Fatal("kid not found")
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	hash := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, hash[:], sig); err != nil {
		t.Fatalf("signature verification failed: %v", err)
	}

	// 验证 claims：用 VerifyToken（正确解析 aud 数组等标准格式）
	claims, err := km.VerifyToken(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "u1" || claims.Audience != "app1" || claims.TenantID != "t_1" {
		t.Fatalf("claims = %+v", claims)
	}
	if claims.Expires <= claims.IssuedAt {
		t.Fatalf("exp <= iat: %+v", claims)
	}
}

func TestKeyRotationKeepsOldKeys(t *testing.T) {
	km := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	kid1, _ := km.GenerateKey("")
	kid2, _ := km.GenerateKey("")
	if kid1 == kid2 {
		t.Fatal("rotation should produce new kid")
	}
	data, _ := km.JWKS("")
	var jwks struct {
		Keys []struct{ Kid string } `json:"keys"`
	}
	json.Unmarshal(data, &jwks)
	if len(jwks.Keys) != 2 {
		t.Fatalf("old key should be retained, keys = %d", len(jwks.Keys))
	}
	// 旧 key 仍可取公钥验证历史 token
	if _, ok := km.GetKey(kid1); !ok {
		t.Fatal("old key missing")
	}
}

// TestTenantKeyringsAreIsolated 守护 R-05：两个租户的 id_token 互不可验签，
// 且 JWKS 只暴露本租户公钥。即使 issuer 不同，跨租户也不能借 JWKS 验签通过。
func TestTenantKeyringsAreIsolated(t *testing.T) {
	ctx := context.Background()
	issuer := "https://auth.example.com"
	store := &memKeyStore{}
	a := oidc.NewKeyManagerWithStore(issuer, oidc.NewTestGate(nil, nil, nil, ""), store, "app")
	b := oidc.NewKeyManager(issuer, oidc.NewTestGate(nil, nil, nil, ""), "app")

	tokenA, err := a.Sign(oidc.TokenClaims{TenantID: "t_a", Subject: "u1", Audience: "app"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	tokenB, err := b.Sign(oidc.TokenClaims{TenantID: "t_b", Subject: "u2", Audience: "app"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.VerifyToken(ctx, tokenB); err == nil {
		t.Fatal("tenant B token must not verify under tenant A keyring")
	}
	if _, err := b.VerifyToken(ctx, tokenA); err == nil {
		t.Fatal("tenant A token must not verify under tenant B keyring")
	}
	if _, err := a.JWKS("t_b"); err == nil {
		t.Fatal("JWKS must not expose another tenant's keys")
	}
	if _, err := a.JWKS("t_a"); err != nil {
		t.Fatalf("own JWKS must be available: %v", err)
	}
}

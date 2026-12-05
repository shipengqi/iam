package oidc_test

import (
	"context"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
)

func TestE2LogoutTokenSignAndVerify(t *testing.T) {
	keys := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	if _, err := keys.GenerateKey(""); err != nil {
		t.Fatal(err)
	}
	token, err := keys.SignLogoutToken(oidc.LogoutTokenClaims{
		TenantID: "t_1", Subject: "u1", ClientID: "rp1", SessionID: "sid1", JTI: "jti1",
	}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := keys.VerifyLogoutToken(context.Background(), token, "rp1")
	if err != nil {
		t.Fatalf("verify logout token: %v", err)
	}
	if claims.TenantID != "t_1" || claims.Subject != "u1" || claims.SessionID != "sid1" || claims.JTI != "jti1" {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if _, err := keys.VerifyLogoutToken(context.Background(), token, "other-rp"); err == nil {
		t.Fatal("logout token must be bound to its audience")
	}
	if _, err := keys.VerifyIDToken(context.Background(), token, "rp1"); err == nil {
		t.Fatal("logout token must not be accepted as an ID token")
	}
}

package oidc_test

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
)

type serviceClients struct{}

func (serviceClients) GetByClientID(_ context.Context, tenantID, clientID string) (*oidc.Client, error) {
	hash, _ := passwordhash.Default().Hash("sa.secret")
	return &oidc.Client{
		TenantID: tenantID, ClientID: clientID, Status: "active",
		ClientType: "confidential", TokenEndpointAuthMethod: "client_secret_basic",
		GrantTypes: []string{"client_credentials"}, Scopes: []string{"billing.read"},
		ResourceAudiences: []string{oidc.UserinfoAudience},
		ServiceAccountID:  "svc_0000000000000000000000000000",
		SecretHash:        hash,
	}, nil
}

func TestClientCredentialsIssuesMachineTokenWithoutUserState(t *testing.T) {
	km := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	km.GenerateKey("t1")
	adm := tenantadmission.NewStubAdmission()
	flow := oidc.NewFlow(nil, nil, km, adm, serviceClients{})
	ctx := oidc.WithClientAuthentication(context.Background(), "t1", "sa", "client_secret_basic", "sa.secret")

	tokens, err := flow.ClientCredentials(ctx, "t1", "sa", "billing.read", oidc.UserinfoAudience)
	if err != nil {
		t.Fatalf("client credentials: %v", err)
	}
	if tokens.RefreshToken != "" || tokens.IDToken != "" {
		t.Fatal("machine token must not carry refresh or ID token")
	}
	claims, err := km.VerifyToken(context.Background(), tokens.AccessToken)
	if err != nil {
		t.Fatalf("verify machine token: %v", err)
	}
	if claims.Subject != "svc_0000000000000000000000000000" || claims.ActorType != "service" {
		t.Fatalf("subject=%q actor=%q", claims.Subject, claims.ActorType)
	}

	// 错误凭证不得签发（同一流程复用 client 认证 seam）。
	bad := oidc.WithClientAuthentication(context.Background(), "t1", "sa", "client_secret_basic", "wrong")
	if _, err := flow.ClientCredentials(bad, "t1", "sa", "billing.read", oidc.UserinfoAudience); err == nil {
		t.Fatal("bad client secret must be denied")
	}
}

// TestClientCheckBusinessScopeUsesDirectory 证明 apps.scopes 不再是业务 scope
// 的签发依据：目录未声明的权限码必须 fail-closed，内建 scope 仍走注册白名单。
func TestClientCheckBusinessScopeUsesDirectory(t *testing.T) {
	c := &oidc.Client{
		TenantID: "t1", ClientID: "app", Status: "active", ClientType: "public",
		TokenEndpointAuthMethod: "none", GrantTypes: []string{"authorization_code"},
		// apps.scopes 里还留着 orders:read，但目录里没有——不能据此签发。
		Scopes:           []string{"openid", "profile", "orders:read"},
		PermissionPoints: []string{},
	}
	if err := c.Check("authorization_code", "orders:read", ""); err == nil {
		t.Fatal("business scope outside permission point directory must be rejected")
	}
	if err := c.Check("authorization_code", "openid profile", ""); err != nil {
		t.Fatalf("registered builtin scopes must be accepted: %v", err)
	}
	c.PermissionPoints = []string{"orders:read"}
	if err := c.Check("authorization_code", "openid orders:read", ""); err != nil {
		t.Fatalf("directory-declared scope must be accepted: %v", err)
	}
	c.Scopes = []string{"openid"}
	if err := c.Check("authorization_code", "profile", ""); err == nil {
		t.Fatal("unregistered builtin scope must still be rejected")
	}
}

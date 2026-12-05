package oidc

import "context"

// flowTestClients is the in-memory registered client used by internal protocol
// tests. It is supplied at construction, so tests and production cross the same seam.
type flowTestClients struct{}

func (flowTestClients) GetByClientID(_ context.Context, tenantID, clientID string) (*Client, error) {
	return &Client{
		TenantID: tenantID, ClientID: clientID, Status: "active",
		ClientType: "public", TokenEndpointAuthMethod: "none",
		RedirectURIs:      []string{"https://app.com/cb", "https://app.example.com/cb"},
		GrantTypes:        []string{"authorization_code", "refresh_token"},
		Scopes:            []string{"openid", "profile", "email", "phone"},
		ResourceAudiences: []string{UserinfoAudience, AdminAudience},
	}, nil
}

// flowTestContext carries the client authentication and original grant binding
// that Flow.Refresh revalidates. It mirrors what the HTTP token endpoint does.
func flowTestContext(tenantID, clientID string) context.Context {
	ctx := WithClientAuthentication(context.Background(), tenantID, clientID, "none", "")
	return WithAuthRequest(ctx, AuthRequest{
		TenantID: tenantID, ClientID: clientID,
		Scope: "openid profile", Resource: UserinfoAudience,
		RedirectURI: "https://app.com/cb",
	})
}

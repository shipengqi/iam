package oidc

import (
	"context"
	"errors"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
)

type stubClientLookup struct {
	clients map[string]*Client
	err     error
}

func (s stubClientLookup) GetByClientID(_ context.Context, tenantID, clientID string) (*Client, error) {
	if s.err != nil {
		return nil, s.err
	}
	c, ok := s.clients[tenantID+":"+clientID]
	if !ok {
		return nil, ErrClientNotFound
	}
	return c, nil
}

func TestClientAuthenticatorEnforcesNonEnumerationAndConfidentialPolicy(t *testing.T) {
	hash, err := passwordhash.Default().Hash("s3cret")
	if err != nil {
		t.Fatal(err)
	}
	lookup := stubClientLookup{clients: map[string]*Client{
		"t1:conf": {
			TenantID: "t1", ClientID: "conf", ClientType: "confidential", Status: "active",
			TokenEndpointAuthMethod: "client_secret_basic", SecretHash: hash,
		},
		"t1:pub": {
			TenantID: "t1", ClientID: "pub", ClientType: "public", Status: "active",
			TokenEndpointAuthMethod: "none",
		},
		"t1:wrong-tenant": {
			TenantID: "t2", ClientID: "wrong-tenant", ClientType: "confidential", Status: "active",
			TokenEndpointAuthMethod: "client_secret_basic", SecretHash: hash,
		},
	}}
	auth := NewClientAuthenticator(lookup)
	ctx := context.Background()

	// 1) 合法 confidential client 成功
	got, err := auth.Authenticate(ctx, "t1", "conf", "client_secret_basic", "s3cret", ClientAuthPolicy{ConfidentialOnly: true})
	if err != nil || got.ClientID != "conf" {
		t.Fatalf("valid confidential client = (%v, %v)", got, err)
	}
	// 2) 不存在、密码错误、租户不符、public client 访问 ConfidentialOnly 均返回同一个 ErrClientAuthFailed（反枚举）
	for _, tc := range []struct {
		name   string
		id     string
		method string
		secret string
		policy ClientAuthPolicy
	}{
		{"unknown", "missing", "client_secret_basic", "s3cret", ClientAuthPolicy{ConfidentialOnly: true}},
		{"wrong secret", "conf", "client_secret_basic", "wrong", ClientAuthPolicy{ConfidentialOnly: true}},
		{"tenant mismatch", "wrong-tenant", "client_secret_basic", "s3cret", ClientAuthPolicy{ConfidentialOnly: true}},
		{"public on confidential-only", "pub", "none", "", ClientAuthPolicy{ConfidentialOnly: true}},
		{"public with basic on confidential-only", "pub", "client_secret_basic", "s3cret", ClientAuthPolicy{ConfidentialOnly: true}},
	} {
		if _, err := auth.Authenticate(ctx, "t1", tc.id, tc.method, tc.secret, tc.policy); !errors.Is(err, ErrClientAuthFailed) {
			t.Fatalf("%s: err = %v, want ErrClientAuthFailed", tc.name, err)
		}
	}
	// 3) 非 ConfidentialOnly 端点允许 public client 使用 none
	gotPub, err := auth.Authenticate(ctx, "t1", "pub", "none", "", ClientAuthPolicy{})
	if err != nil || gotPub.ClientID != "pub" {
		t.Fatalf("public client = (%v, %v)", gotPub, err)
	}
	// 4) 存储故障保持原样上抛（503），不伪装成 401
	boom := errors.New("db down")
	failing := NewClientAuthenticator(stubClientLookup{err: boom})
	if _, err := failing.Authenticate(ctx, "t1", "conf", "client_secret_basic", "s3cret", ClientAuthPolicy{}); !errors.Is(err, boom) {
		t.Fatalf("store error = %v, want %v", err, boom)
	}
}

func TestValidateAuthorizationRequestDefaultsAudienceAndEnforcesOpenID(t *testing.T) {
	client := &Client{
		TenantID: "t1", ClientID: "app1", Status: "active",
		RedirectURIs:      []string{"https://app.example.com/cb"},
		GrantTypes:        []string{"authorization_code"},
		Scopes:            []string{"openid", "profile"},
		ResourceAudiences: []string{UserinfoAudience},
	}
	req := AuthRequest{
		ClientID: "app1", RedirectURI: "https://app.example.com/cb",
		ResponseType: "code", Scope: "openid profile", State: "st",
		CodeChallenge: "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG", CodeChallengeMethod: "S256",
		TenantID: "t1",
	}
	if err := ValidateAuthorizationRequest(client, &req); err != nil {
		t.Fatalf("valid auth request rejected: %v", err)
	}
	if req.Resource != UserinfoAudience {
		t.Fatalf("default resource = %q, want %q", req.Resource, UserinfoAudience)
	}

	noOpenID := req
	noOpenID.Scope = "profile"
	var oauth *OAuthError
	if err := ValidateAuthorizationRequest(client, &noOpenID); !errors.As(err, &oauth) || oauth.Code != "invalid_scope" {
		t.Fatalf("missing openid err = %v, want invalid_scope", err)
	}
}

package oidc

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
)

// ClientLookup is the minimal read port needed to authenticate an OAuth client.
type ClientLookup interface {
	GetByClientID(ctx context.Context, tenantID, clientID string) (*Client, error)
}

// ClientAuthPolicy configures which client types an endpoint accepts.
type ClientAuthPolicy struct {
	// ConfidentialOnly restricts the endpoint to confidential clients using
	// client_secret_basic (RFC 7662 introspect, authorize-check, client_credentials).
	ConfidentialOnly bool
}

// ErrClientAuthFailed is the uniform 401 invalid_client error returned on any
// client authentication failure so callers cannot enumerate unknown client_ids.
var ErrClientAuthFailed = &OAuthError{
	Code:        "invalid_client",
	Description: "client authentication failed",
	Status:      http.StatusUnauthorized,
}

// ClientAuthenticator is the single module owning OAuth2 client lookup, tenant
// ownership, confidential-only enforcement, secret verification and
// non-enumeration 401 vs fail-closed 503 error mapping.
type ClientAuthenticator struct {
	clients ClientLookup
}

func NewClientAuthenticator(clients ClientLookup) *ClientAuthenticator {
	return &ClientAuthenticator{clients: clients}
}

func (a *ClientAuthenticator) Authenticate(
	ctx context.Context,
	tenantID, clientID, method, secret string,
	policy ClientAuthPolicy,
) (*Client, error) {
	if a == nil || a.clients == nil || tenantID == "" || clientID == "" {
		return nil, ErrClientAuthFailed
	}
	if policy.ConfidentialOnly && (method != "client_secret_basic" || secret == "") {
		return nil, ErrClientAuthFailed
	}
	client, err := a.clients.GetByClientID(ctx, tenantID, clientID)
	if err != nil {
		if errors.Is(err, ErrClientNotFound) {
			return nil, ErrClientAuthFailed
		}
		// Storage/infrastructure failures stay fail-closed (503), never disguised as 401.
		return nil, err
	}
	if client == nil || client.TenantID != tenantID || client.ClientID != clientID {
		return nil, ErrClientAuthFailed
	}
	if policy.ConfidentialOnly && (client.ClientType != "confidential" || client.TokenEndpointAuthMethod != "client_secret_basic") {
		return nil, ErrClientAuthFailed
	}
	if err := client.Authenticate(method, secret); err != nil {
		return nil, ErrClientAuthFailed
	}
	return client, nil
}

// ValidateAuthorizationRequest enforces the shared authorization-request rules
// after redirect_uri ownership has been verified: default audience, client
// grant/scope/resource policy, required openid scope, and PKCE/response_type checks.
func ValidateAuthorizationRequest(client *Client, req *AuthRequest) error {
	if req.Resource == "" {
		req.Resource = UserinfoAudience
	}
	if err := client.Check("authorization_code", req.Scope, req.Resource); err != nil {
		return err
	}
	if !slices.Contains(strings.Fields(req.Scope), "openid") {
		return ProtocolError("invalid_scope", "openid scope is required")
	}
	if req.ResponseType != "code" {
		return ProtocolError("unsupported_response_type", "only code is supported")
	}
	if err := req.Validate(); err != nil {
		return ProtocolError("invalid_request", err.Error())
	}
	return nil
}

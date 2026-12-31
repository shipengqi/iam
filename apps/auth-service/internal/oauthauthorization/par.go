package oauthauthorization

import (
	"context"
	"net/url"
	"strings"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/parstore"
)

type PARInput struct {
	TenantID, ClientID, Method, Secret string
	Params                             url.Values
}
type PARResult struct {
	RequestURI string `json:"request_uri"`
	ExpiresIn  int    `json:"expires_in"`
}

func (r *Module) Push(ctx context.Context, in PARInput) (PARResult, error) {
	form := in.Params
	for key, values := range form {
		if len(values) != 1 {
			return PARResult{}, oidc.ProtocolError("invalid_request", "duplicate "+key)
		}
	}
	if in.TenantID == "" {
		return PARResult{}, oidc.ProtocolError("invalid_request", "tenant_id is required")
	}
	client, err := oidc.NewClientAuthenticator(r.clients).Authenticate(ctx, in.TenantID, in.ClientID, in.Method, in.Secret, oidc.ClientAuthPolicy{})
	if err != nil {
		return PARResult{}, err
	}
	req := oidc.AuthRequest{ClientID: in.ClientID, RedirectURI: form.Get("redirect_uri"), ResponseType: form.Get("response_type"), Scope: form.Get("scope"), State: form.Get("state"), Nonce: form.Get("nonce"), CodeChallenge: form.Get("code_challenge"), CodeChallengeMethod: form.Get("code_challenge_method"), Resource: form.Get("resource"), TenantID: in.TenantID}
	if !client.AllowsRedirect(req.RedirectURI) {
		return PARResult{}, oidc.ProtocolError("invalid_request", "redirect_uri is not registered")
	}
	if err := oidc.ValidateAuthorizationRequest(client, &req); err != nil {
		return PARResult{}, err
	}
	for _, key := range []string{"request", "claims"} {
		if form.Has(key) {
			return PARResult{}, oidc.ProtocolError("invalid_request", key+" is not supported")
		}
	}
	if mode := form.Get("response_mode"); mode != "" && mode != "query" {
		return PARResult{}, oidc.ProtocolError("invalid_request", "unsupported response_mode")
	}
	if _, err := ParseStepUp(form); err != nil {
		return PARResult{}, oidc.ProtocolError("invalid_request", "unsupported prompt/max_age/acr_values")
	}
	params := url.Values{}
	for key, values := range form {
		if key != "client_secret" {
			params[key] = append([]string(nil), values...)
		}
	}
	params.Set("resource", req.Resource)
	params.Set("client_id", strings.TrimSpace(in.ClientID))
	uri, err := r.pushed.Push(ctx, parstore.Record{TenantID: in.TenantID, ClientID: in.ClientID, Params: params})
	return PARResult{RequestURI: uri, ExpiresIn: int(parstore.TTL.Seconds())}, err
}

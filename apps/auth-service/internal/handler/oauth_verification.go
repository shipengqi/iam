package handler

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
)

type clientCredentials struct {
	ClientID string
	Method   string
	Secret   string
}

type clientAuthOptions struct {
	confidentialOnly bool
	rejectAssertion  bool
	// missingClientAsUnauthorized makes empty client_id return 401 invalid_client
	// (used by RFC 7009 /revoke to avoid distinguishing missing vs unknown client).
	missingClientAsUnauthorized bool
	// badEncodingAsUnauthorized maps malformed RFC 6749 §2.3.1 encoding to 401
	// invalid_client instead of 400 invalid_request.
	badEncodingAsUnauthorized bool
}

// parseBasicClientAuth extracts HTTP Basic credentials and decodes client_id
// and client_secret per RFC 6749 §2.3.1 (application/x-www-form-urlencoded).
// Every OAuth endpoint (token, PAR, revoke, introspect, authorize-check) uses
// this single decoder so URL-encoded characters in secrets behave identically.
func parseBasicClientAuth(req *http.Request) (clientID, secret string, ok bool, err error) {
	rawID, rawSecret, present := req.BasicAuth()
	if !present {
		return "", "", false, nil
	}
	clientID, err = url.QueryUnescape(rawID)
	if err != nil {
		return "", "", true, err
	}
	secret, err = url.QueryUnescape(rawSecret)
	if err != nil {
		return "", "", true, err
	}
	return clientID, secret, true, nil
}

// parseFormClientAuth is the single parser for form-based OAuth endpoints
// (/oauth2/token, /oauth2/par, /oauth2/revoke). It enforces client_secret_basic
// (never client_secret_post), RFC 6749 §2.3.1 URL decoding, and rejects
// conflicting client_id between Basic header and form body.
func parseFormClientAuth(req *http.Request, form url.Values, opts clientAuthOptions) (clientCredentials, error) {
	invalidClient := &oidc.OAuthError{
		Code: "invalid_client", Description: "client authentication failed", Status: http.StatusUnauthorized,
	}
	if opts.rejectAssertion {
		if form.Has("client_secret") || form.Has("assertion") {
			return clientCredentials{}, oidc.ProtocolError("invalid_request", "only client_secret_basic is supported")
		}
	} else if form.Has("client_secret") {
		return clientCredentials{}, oidc.ProtocolError("invalid_request", "client_secret_post is not supported")
	}

	if opts.confidentialOnly {
		id, secret, ok, err := parseBasicClientAuth(req)
		if !ok {
			return clientCredentials{}, invalidClient
		}
		if err != nil {
			if opts.badEncodingAsUnauthorized {
				return clientCredentials{}, invalidClient
			}
			return clientCredentials{}, oidc.ProtocolError("invalid_request", "invalid client encoding")
		}
		if form.Has("client_id") && form.Get("client_id") != id {
			return clientCredentials{}, oidc.ProtocolError("invalid_request", "conflicting client_id")
		}
		return clientCredentials{ClientID: id, Method: "client_secret_basic", Secret: secret}, nil
	}

	clientID := strings.TrimSpace(form.Get("client_id"))
	if req.Header.Get("Authorization") != "" {
		id, secret, ok, err := parseBasicClientAuth(req)
		if !ok {
			return clientCredentials{}, invalidClient
		}
		if err != nil {
			if opts.badEncodingAsUnauthorized {
				return clientCredentials{}, invalidClient
			}
			return clientCredentials{}, oidc.ProtocolError("invalid_request", "invalid client encoding")
		}
		if clientID != "" && clientID != id {
			return clientCredentials{}, oidc.ProtocolError("invalid_request", "conflicting client_id")
		}
		return clientCredentials{ClientID: id, Method: "client_secret_basic", Secret: secret}, nil
	}
	if clientID == "" {
		if opts.missingClientAsUnauthorized {
			return clientCredentials{}, invalidClient
		}
		return clientCredentials{}, oidc.ProtocolError("invalid_request", "client_id is required")
	}
	return clientCredentials{ClientID: clientID, Method: "none"}, nil
}

var (
	errDPoPProofRequired  = errors.New("DPoP proof required")
	errDPoPProofInvalid   = errors.New("invalid DPoP proof")
	errDPoPUnexpectedProof = errors.New("token is not DPoP-bound")
)

// verifyDPoPBinding is the single RFC 9449 cnf.jkt possession guard shared by
// userinfo, RFC 7662 introspect, and authorize-check:
//   - DPoP-bound token (cnfJKT != "") requires a valid proof matching cnfJKT;
//   - Bearer token (cnfJKT == "") rejects any attached DPoP proof.
func verifyDPoPBinding(ctx context.Context, verifier DPoPVerifier, cnfJKT, proof, method, uri, token string) error {
	proof = strings.TrimSpace(proof)
	if cnfJKT == "" {
		if proof != "" {
			return errDPoPUnexpectedProof
		}
		return nil
	}
	if proof == "" || verifier == nil || strings.TrimSpace(method) == "" || strings.TrimSpace(uri) == "" {
		return errDPoPProofRequired
	}
	p, err := verifier.Verify(ctx, proof, method, uri, token)
	if err != nil || subtle.ConstantTimeCompare([]byte(cnfJKT), []byte(p.JKT)) != 1 {
		return errDPoPProofInvalid
	}
	return nil
}

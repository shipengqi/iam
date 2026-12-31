package oauthauthorization

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type ConsentInput struct {
	Token                string
	Approved             bool
	Scopes, SessionToken string
}
type ConsentChallenge struct {
	Token      string              `json:"token"`
	ClientID   string              `json:"client_id"`
	ClientName string              `json:"client_name"`
	Resource   string              `json:"resource"`
	Scopes     []map[string]string `json:"scopes"`
}

func authorizationRequirements(q url.Values) url.Values {
	out := url.Values{}
	for _, key := range []string{"prompt", "max_age", "acr_values"} {
		if q.Has(key) {
			out[key] = append([]string(nil), q[key]...)
		}
	}
	return out
}
func transactionError(err error) error {
	if errors.Is(err, authtxn.ErrInvalidTransaction) {
		return response.NewAPIError(response.CodeUnauthorized, "authorization transaction is invalid or expired", nil)
	}
	return err
}
func (r *Module) transaction(ctx context.Context, token string, consume bool) (authtxn.Transaction, error) {
	if strings.TrimSpace(token) == "" {
		return authtxn.Transaction{}, response.NewAPIError(response.CodeValidation, "token is required", nil)
	}
	if r.transactions == nil {
		return authtxn.Transaction{}, response.NewAPIError(response.CodeStateUnavailable, "authorization transaction store is not configured", nil)
	}
	var txn authtxn.Transaction
	var err error
	if consume {
		txn, err = r.transactions.Take(ctx, token)
	} else {
		txn, err = r.transactions.Inspect(ctx, token)
	}
	return txn, transactionError(err)
}
func consentContext(ctx context.Context, tenant string) context.Context {
	return credentialgate.WithMemo(tenantadmission.WithRequestMemo(domain.WithTenant(ctx, tenant)))
}
func requestFor(txn authtxn.Transaction) oidc.AuthRequest {
	b := txn.Binding
	return oidc.AuthRequest{ClientID: b.ClientID, RedirectURI: b.RedirectURI, ResponseType: b.ResponseType, Scope: b.Scope, State: b.State, Nonce: b.Nonce, CodeChallenge: b.CodeChallenge, CodeChallengeMethod: b.CodeChallengeMethod, Resource: b.Resource, TenantID: txn.Subject.TenantID}
}

// consentSession rechecks the original session as well as the browser identity before any grant write.
func (r *Module) consentSession(ctx context.Context, txn authtxn.Transaction, token string) (string, error) {
	sess, err := r.session(ctx, txn.Subject.TenantID, token, txn.Subject.UserID, 0, true)
	if err != nil {
		return "", err
	}
	handle := ""
	if sess != nil {
		handle = sess.Handle
	}
	if txn.SessionHandle != "" {
		original, err := r.sessions.GetByHandle(ctx, txn.Subject.TenantID, txn.SessionHandle)
		if errors.Is(err, sso.ErrNoSession) || err == nil && original == nil {
			return "", oidc.ProtocolError("login_required", "original login session is no longer valid")
		}
		if err != nil {
			return "", response.NewAPIError(response.CodeStateUnavailable, "SSO session store is temporarily unavailable", nil)
		}
		if original.TenantID != txn.Subject.TenantID || original.UserID != txn.Subject.UserID {
			return "", response.NewAPIError(response.CodeUnauthorized, "SSO session does not belong to this authorization", nil)
		}
		handle = original.Handle
	}
	return handle, nil
}
func (r *Module) Challenge(base context.Context, token, sessionToken string) (ConsentChallenge, error) {
	txn, err := r.transaction(base, token, false)
	if err != nil {
		return ConsentChallenge{}, err
	}
	ctx := consentContext(base, txn.Subject.TenantID)
	if _, err := r.admission.Admit(ctx, txn.Subject.TenantID); err != nil {
		return ConsentChallenge{}, err
	}
	if _, err := r.consentSession(ctx, txn, sessionToken); err != nil {
		var oauth *oidc.OAuthError
		if errors.As(err, &oauth) && oauth.Code == "login_required" {
			return ConsentChallenge{}, response.NewAPIError(response.CodeUnauthorized, "original login session is no longer valid", nil)
		}
		return ConsentChallenge{}, err
	}
	name := txn.Binding.ClientID
	client, err := r.clients.GetByClientID(ctx, txn.Subject.TenantID, txn.Binding.ClientID)
	if err != nil && !errors.Is(err, oidc.ErrClientNotFound) {
		return ConsentChallenge{}, response.NewAPIError(response.CodeStateUnavailable, "client metadata temporarily unavailable", nil)
	}
	if client != nil && strings.TrimSpace(client.Name) != "" {
		name = client.Name
	}
	scopes := make([]map[string]string, 0)
	for _, scope := range strings.Fields(txn.Binding.Scope) {
		scopes = append(scopes, map[string]string{"code": scope})
	}
	return ConsentChallenge{Token: token, ClientID: txn.Binding.ClientID, ClientName: name, Resource: txn.Binding.Resource, Scopes: scopes}, nil
}

// Decide consumes once, revalidates current assurance and client policy, then writes consent and issues a code.
func (r *Module) Decide(base context.Context, in ConsentInput) (Result, error) {
	txn, err := r.transaction(base, in.Token, true)
	if err != nil {
		return Result{}, err
	}
	ctx := consentContext(base, txn.Subject.TenantID)
	if _, err := r.admission.Admit(ctx, txn.Subject.TenantID); err != nil {
		return Result{}, err
	}
	req := requestFor(txn)
	client, err := r.clients.GetByClientID(ctx, req.TenantID, req.ClientID)
	if err != nil && !errors.Is(err, oidc.ErrClientNotFound) {
		return Result{}, err
	}
	if client == nil || !client.AllowsRedirect(req.RedirectURI) {
		return Result{}, response.NewAPIError(response.CodeValidation, "client or redirect_uri is no longer registered", nil)
	}
	if err := oidc.ValidateAuthorizationRequest(client, &req); err != nil {
		return callbackError(req, err)
	}
	if !in.Approved {
		target, err := oidc.CallbackURL(req.RedirectURI, url.Values{"error": {"access_denied"}, "state": {req.State}})
		return Result{RedirectURL: target}, err
	}
	granted := map[string]bool{}
	for _, s := range strings.Fields(in.Scopes) {
		granted[s] = true
	}
	for _, s := range strings.Fields(req.Scope) {
		if !granted[s] {
			return callbackError(req, oidc.ProtocolError("invalid_scope", "requested scope was not consented"))
		}
	}
	handle, err := r.consentSession(ctx, txn, in.SessionToken)
	if err != nil {
		return callbackError(req, err)
	}
	step, err := ParseStepUp(txn.Requirements)
	if err != nil {
		return callbackError(req, oidc.ProtocolError("invalid_request", "unsupported prompt/max_age/acr_values"))
	}
	if !step.Satisfied(txn.Subject, txn.Fresh, r.now().UTC()) {
		return callbackError(req, oidc.ProtocolError("login_required", "authentication requirements not satisfied"))
	}
	decision, err := r.decideSubject(ctx, txn.Subject)
	if err != nil {
		return Result{}, err
	}
	if !decision.Complete() {
		return callbackError(req, oidc.ProtocolError("login_required", "additional authentication is required"))
	}
	if err := r.consents.Grant(ctx, txn.Subject.TenantID, txn.Subject.UserID, req.ClientID, req.Scope); err != nil {
		return Result{}, err
	}
	return r.completeAuthorization(ctx, req, txn.Subject, handle)
}

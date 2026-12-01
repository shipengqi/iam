package oidc

import (
	"context"
	"errors"
	"golang.org/x/crypto/bcrypt"
	"net/url"
	"strings"
)

const UserinfoAudience = "iam-userinfo"
const AdminAudience = "iam-admin"

// Client is the current registered policy, never a token's cached authority.
type Client struct {
	TenantID, ClientID, Name, RedirectURI                                       string
	RedirectURIs, GrantTypes, Scopes, ResourceAudiences, PostLogoutRedirectURIs []string
	ClientType, TokenEndpointAuthMethod, SecretHash, Status                     string
	BackChannelLogoutURI                                                        string
	BackChannelLogoutSessionRequired                                            bool
}
type ClientReader interface {
	GetByClientID(context.Context, string, string) (*Client, error)
}

var ErrClientNotFound = errors.New("oidc: client not found")

type OAuthError struct {
	Code, Description string
	Status            int
}

func (e *OAuthError) Error() string { return e.Code + ": " + e.Description }
func ProtocolError(code, description string) error {
	return &OAuthError{Code: code, Description: description, Status: 400}
}

func (c *Client) AllowsRedirect(uri string) bool {
	return ValidRedirect(uri) && contains(c.RedirectURIs, uri)
}
func ValidRedirect(uri string) bool {
	u, err := url.Parse(uri)
	return err == nil && u.IsAbs() && u.Host != "" && u.User == nil && u.Fragment == "" && !strings.Contains(uri, "*") &&
		(u.Scheme == "https" || (u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")))
}
func (c *Client) Check(grant, scope, resource string) error {
	if c == nil || c.Status != "active" {
		return ProtocolError("unauthorized_client", "client is unavailable")
	}
	if !contains(c.GrantTypes, grant) {
		return ProtocolError("unauthorized_client", "grant is not registered")
	}
	for _, s := range strings.Fields(scope) {
		if !contains(c.Scopes, s) {
			return ProtocolError("invalid_scope", "scope is not registered")
		}
	}
	if resource != "" && !contains(c.ResourceAudiences, resource) {
		return ProtocolError("invalid_target", "resource is not registered")
	}
	return nil
}
func (c *Client) Authenticate(method, secret string) error {
	invalid := &OAuthError{Code: "invalid_client", Description: "client authentication failed", Status: 401}
	if c == nil || c.Status != "active" {
		return invalid
	}
	switch {
	case c.ClientType == "public" && c.TokenEndpointAuthMethod == "none":
		if method != "none" || secret != "" {
			return invalid
		}
		return nil
	case c.ClientType == "confidential" && c.TokenEndpointAuthMethod == "client_secret_basic":
		if method != "client_secret_basic" || secret == "" || bcrypt.CompareHashAndPassword([]byte(c.SecretHash), []byte(secret)) != nil {
			return invalid
		}
		return nil
	default:
		return invalid
	}
}
func contains(items []string, value string) bool {
	for _, v := range items {
		if v == value {
			return true
		}
	}
	return false
}
func validVerifier(v string) bool {
	if len(v) < 43 || len(v) > 128 {
		return false
	}
	for _, c := range v {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strings.ContainsRune("-._~", c)) {
			return false
		}
	}
	return true
}
func validChallenge(v string) bool {
	if len(v) != 43 {
		return false
	}
	for _, c := range v {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
func CallbackURL(uri string, values url.Values) (string, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return "", err
	}
	q := u.Query()
	for k, v := range values {
		q.Del(k)
		for _, item := range v {
			if item != "" {
				q.Add(k, item)
			}
		}
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

type authenticatedClientKey struct{}
type clientAuthentication struct{ TenantID, ClientID, Method, Secret string }

func WithClientAuthentication(ctx context.Context, tenant, client, method, secret string) context.Context {
	return context.WithValue(ctx, authenticatedClientKey{}, clientAuthentication{tenant, client, method, secret})
}
func (f *Flow) SetClientReader(reader ClientReader) {
	if reader == nil {
		panic("oidc: client policy reader required")
	}
	f.clients = reader
}

type authorizationKey struct{}

func withAuthorization(ctx context.Context, req AuthRequest) context.Context {
	return context.WithValue(ctx, authorizationKey{}, req)
}
func authorizationFromContext(ctx context.Context) AuthRequest {
	req, _ := ctx.Value(authorizationKey{}).(AuthRequest)
	return req
}

// ClientIDFromContext 返回已通过客户端认证的 client_id；刷新提交用它绑定结果回取。
func ClientIDFromContext(ctx context.Context) string {
	auth, _ := ctx.Value(authenticatedClientKey{}).(clientAuthentication)
	return auth.ClientID
}

type refreshRequestKey struct{}

// WithRefreshRequest 传递可选的 request_id 与规范化参数指纹。
// 它由 Token 端点从表单读取，不是身份凭据，不替代 Refresh Token 校验。
func WithRefreshRequest(ctx context.Context, requestID, fingerprint string) context.Context {
	return context.WithValue(ctx, refreshRequestKey{}, struct{ ID, Fingerprint string }{requestID, fingerprint})
}

func refreshRequestFromContext(ctx context.Context) (string, string) {
	v, _ := ctx.Value(refreshRequestKey{}).(struct{ ID, Fingerprint string })
	return v.ID, v.Fingerprint
}

func (f *Flow) TokenTenant(ctx context.Context, grant, credential string) (string, error) {
	if credential == "" {
		return "", ProtocolError("invalid_request", "credential is required")
	}
	if grant == "authorization_code" {
		inspector, ok := f.codes.(interface {
			Inspect(context.Context, string) (AuthRequest, string, error)
		})
		if !ok {
			return "", errors.New("oidc: code inspection unavailable")
		}
		req, _, err := inspector.Inspect(ctx, credential)
		return req.TenantID, err
	}
	inspector, ok := f.refresh.(interface {
		Inspect(context.Context, string) (AuthRequest, error)
	})
	if !ok {
		return "", errors.New("oidc: refresh inspection unavailable")
	}
	req, err := inspector.Inspect(ctx, credential)
	return req.TenantID, err
}
func (f *Flow) client(ctx context.Context, tenant, client, grant, scope, resource string, authenticate bool) (*Client, error) {
	if f.clients == nil {
		return nil, errors.New("oidc: client policy reader is not configured")
	}
	c, err := f.clients.GetByClientID(ctx, tenant, client)
	if err != nil {
		return nil, err
	}
	if c == nil || c.TenantID != tenant || c.ClientID != client {
		return nil, ErrClientNotFound
	}
	if authenticate {
		a, ok := ctx.Value(authenticatedClientKey{}).(clientAuthentication)
		if !ok || a.TenantID != tenant || a.ClientID != client {
			return nil, &OAuthError{Code: "invalid_client", Description: "client authentication required", Status: 401}
		}
		if err := c.Authenticate(a.Method, a.Secret); err != nil {
			return nil, err
		}
	}
	if err := c.Check(grant, scope, resource); err != nil {
		return nil, err
	}
	return c, nil
}

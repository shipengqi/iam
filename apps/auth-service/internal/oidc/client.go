package oidc

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"

	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
	"github.com/iam-platform/iam/apps/auth-service/internal/scopecheck"
	"github.com/iam-platform/iam/packages/go/domain/oidcpolicy"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
)

const UserinfoAudience = "iam-userinfo"
const AdminAudience = "iam-admin"

// Client is the current registered policy, never a token's cached authority.
type Client struct {
	TenantID, ClientID, Name, RedirectURI                                       string
	RedirectURIs, GrantTypes, Scopes, ResourceAudiences, PostLogoutRedirectURIs []string
	ClientType, TokenEndpointAuthMethod, SecretHash, Status                     string
	// ServiceAccountID 非空的 client 是机器主体，sub 用它而非用户 ID。
	ServiceAccountID string
	// PermissionPoints 是该应用权限点目录中的 active 权限码。
	// 生产读者总是填充它（空目录时为空切片）；nil 只出现在不关注 scope 的
	// 单测夹具中，此时沿用旧 Scopes 列表，避免测试基建分裂。
	PermissionPoints []string
	// VerifiedDomains 是应用已验证且仍在有效期/宽限期内的主机名。
	// 生产读者总是填充它；nil 只出现在不校验自定义 audience 的单测夹具中。
	VerifiedDomains                  []string
	BackChannelLogoutURI             string
	BackChannelLogoutSessionRequired bool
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
	return oidcpolicy.ValidRedirect(oidcpolicy.Redirect, uri) && contains(c.RedirectURIs, uri)
}
func (c *Client) Check(grant, scope, resource string) error {
	if (ClientEligibility{Client: c}).Decide() != ClientEligible {
		return ProtocolError("unauthorized_client", "client is unavailable")
	}
	if !contains(c.GrantTypes, grant) {
		return ProtocolError("unauthorized_client", "grant is not registered")
	}
	for _, s := range strings.Fields(scope) {
		if scopecheck.Builtins[s] {
			// OIDC 内建 scope 保留注册白名单校验（不查权限点目录）。
			if !contains(c.Scopes, s) {
				return ProtocolError("invalid_scope", "scope is not registered")
			}
			continue
		}
		// 业务 scope 的权威来源是应用的权限点目录，不是 apps.scopes 自由字符串：
		// 后者只是管理面的登记信息，不构成签发依据（fail closed）。
		registered := c.Scopes
		if c.PermissionPoints != nil {
			registered = c.PermissionPoints
		}
		if !contains(registered, s) {
			return ProtocolError("invalid_scope", "scope is not registered")
		}
	}
	if resource != "" {
		// 逐码点精确匹配，不做 URI/Unicode 归一化（RFC 9728 §6）。
		if !contains(c.ResourceAudiences, resource) {
			return ProtocolError("invalid_target", "resource is not registered")
		}
		if resource != UserinfoAudience && resource != AdminAudience {
			if !validResourceURI(resource) || !contains(c.VerifiedDomains, resourceHost(resource)) {
				return ProtocolError("invalid_target", "resource host is not verified")
			}
		}
	}
	return nil
}

// validResourceURI 是运行时 resource 参数的最低形态：绝对 https URI，
// 无 query/fragment/userinfo/opaque，host 不是 IP 直连。
func validResourceURI(resource string) bool {
	u, err := url.Parse(resource)
	if err != nil || !u.IsAbs() || u.Scheme != "https" || u.Fragment != "" || u.RawQuery != "" ||
		u.User != nil || u.Opaque != "" || u.Host == "" {
		return false
	}
	host := u.Hostname()
	return host != "" && net.ParseIP(host) == nil
}

func resourceHost(resource string) string {
	u, err := url.Parse(resource)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}
func (c *Client) Authenticate(method, secret string) error {
	invalid := &OAuthError{Code: "invalid_client", Description: "client authentication failed", Status: 401}
	if (ClientEligibility{Client: c}).Decide() != ClientEligible {
		return invalid
	}
	switch {
	case c.ClientType == "public" && c.TokenEndpointAuthMethod == "none":
		if method != "none" || secret != "" {
			return invalid
		}
		return nil
	case c.ClientType == "confidential" && c.TokenEndpointAuthMethod == "client_secret_basic":
		if method != "client_secret_basic" || secret == "" || !passwordhash.Default().Verify(c.SecretHash, secret) {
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

// dpopKey 携带已验证的 DPoP 证明 jkt；它只由 HTTP 层在验签通过后写入，
// Flow 签发时读取并绑定到 token 的 cnf.jkt。token-supplied jkt 一律不被接受。
type dpopKey struct{}

// WithDPoP 把已验证的 jkt 绑定到请求上下文。
func WithDPoP(ctx context.Context, jkt string) context.Context {
	return context.WithValue(ctx, dpopKey{}, jkt)
}

// DPoPJKTFromContext 返回本次请求已验证的 jkt。
func DPoPJKTFromContext(ctx context.Context) string {
	jkt, _ := ctx.Value(dpopKey{}).(string)
	return jkt
}

type authorizationKey struct{}

func withAuthorization(ctx context.Context, req AuthRequest) context.Context {
	return context.WithValue(ctx, authorizationKey{}, req)
}

// WithAuthRequest 把原始授权事实绑定到 ctx。RefreshStore 适配器在记录 refresh
// token 时必须保留这份绑定，Flow.Refresh 后续会重新校验；它不是身份凭据，
// 也不替代客户端认证。
func WithAuthRequest(ctx context.Context, req AuthRequest) context.Context {
	return withAuthorization(ctx, req)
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

// ClientCredentials 为 confidential service account 签发机器 access token。
// 机器主体不查用户状态、不签 refresh/ID token；租户来自经授权的 HTTP 入口，
// 由调用方在 ctx 中绑定，Flow 自身再准入一次，绝不信任表单声明。
func (f *Flow) ClientCredentials(ctx context.Context, tenantID, clientID, scope, resource string) (*TokenResponse, error) {
	client, err := f.client(ctx, tenantID, clientID, "client_credentials", scope, resource, true)
	if err != nil {
		return nil, err
	}
	if client.ServiceAccountID == "" {
		return nil, ProtocolError("unauthorized_client", "client is not a service account")
	}
	adm, err := f.admitForClaims(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	subject := client.ServiceAccountID
	if err := f.checkContext(ctx, credentialgate.OperationIssue, credentialgate.Facts{
		TenantID: tenantID, UserID: subject, ClientID: clientID,
		Scope: scope, Audience: resource, Grant: "client_credentials",
		ActorType: credentialgate.ActorService,
	}); err != nil {
		return nil, err
	}
	accessTTL := adm.Config().Auth.Token.AccessTTL()
	access, err := f.keys.SignWithContext(ctx, TokenClaims{
		Subject: subject, ActorType: credentialgate.ActorService,
		Audience: resource, Audiences: []string{resource}, ClientID: clientID,
		Scope: scope, Purpose: "access", TenantID: tenantID,
		PolicyVersion: adm.PolicyVersion(), CNFJKT: DPoPJKTFromContext(ctx),
	}, accessTTL)
	if err != nil {
		return nil, err
	}
	return &TokenResponse{
		AccessToken: access, TokenType: "Bearer", ExpiresIn: int(accessTTL.Seconds()), Scope: scope,
	}, nil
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

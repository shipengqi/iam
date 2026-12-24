// Package sdk 提供 IAM OIDC 客户端 SDK。
// Discovery 使用 OpenID 认证的 zitadel/oidc 库，Token 流程用标准库实现以保持轻量。
package sdk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/client"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	standardo "github.com/zitadel/oidc/v3/pkg/oidc"
)

// Config SDK 配置。
type Config struct {
	Resource     string
	Scope        string // 缺省为 "openid profile"
	Issuer       string // 如 https://auth.example.com
	ClientID     string
	ClientSecret string
	RedirectURI  string
	HTTPClient   *http.Client
	// DPoP 可选：配置后 Exchange / Refresh / ClientCredentials 自动附加 DPoP 头绑定密钥。
	DPoP *DPoPSigner
}

// Client IAM OIDC 客户端。
type Client struct {
	cfg       Config
	http      *http.Client
	discovery *Discovery
	// keySet 复用同一份 JWKS 缓存，避免每次校验都重新拉取签名密钥。
	keySet standardo.KeySet
}

// Discovery 是 OIDC discovery 文档的子集。
type Discovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
	EndSessionEndpoint    string `json:"end_session_endpoint"`
	// PAREndpoint 是 RFC 9126 的 pushed authorization request 端点。
	// 认证库的 discovery 结构未暴露该字段，因此单独读取 well-known 文档补齐。
	PAREndpoint        string `json:"pushed_authorization_request_endpoint"`
	RevocationEndpoint string `json:"revocation_endpoint"`
}

// New 创建客户端并执行 Discovery。
func New(ctx context.Context, cfg Config) (*Client, error) {
	if cfg.Issuer == "" || cfg.ClientID == "" {
		return nil, errors.New("sdk: issuer and client_id are required")
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	// 使用认证级库的 Discovery（处理 well-known 路径与校验）
	doc, err := client.Discover(ctx, cfg.Issuer, httpClient)
	if err != nil {
		return nil, fmt.Errorf("sdk: discovery failed: %w", err)
	}
	if doc.Issuer != cfg.Issuer {
		return nil, errors.New("sdk: discovery issuer mismatch")
	}
	parURL, revokeURL := extraDiscoveryEndpoints(ctx, cfg.Issuer, httpClient)
	return &Client{
		cfg: cfg, http: httpClient,
		discovery: &Discovery{
			Issuer: doc.Issuer, AuthorizationEndpoint: doc.AuthorizationEndpoint,
			TokenEndpoint: doc.TokenEndpoint, JWKSURI: doc.JwksURI,
			UserinfoEndpoint: doc.UserinfoEndpoint, EndSessionEndpoint: doc.EndSessionEndpoint,
			PAREndpoint: parURL, RevocationEndpoint: revokeURL,
		},
		keySet: rp.NewRemoteKeySet(httpClient, doc.JwksURI),
	}, nil
}

// maxResponseBytes 限制 SDK 读取的响应体大小，防止恶意/异常服务端耗尽内存。
const maxResponseBytes = 1 << 20

func decodeJSONLimited(body io.Reader, out any) error {
	return json.NewDecoder(io.LimitReader(body, maxResponseBytes)).Decode(out)
}

// drainAndClose 读完（有界）并关闭响应体，让连接可复用；错误响应同样适用。
func drainAndClose(body io.ReadCloser) {
	_, _ = io.Copy(io.Discard, io.LimitReader(body, maxResponseBytes))
	_ = body.Close()
}

// extraDiscoveryEndpoints 读取 well-known 文档里的 PAR 与撤销端点。取不到时返回空串。
func extraDiscoveryEndpoints(ctx context.Context, issuer string, httpClient *http.Client) (string, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		strings.TrimRight(issuer, "/")+"/.well-known/openid-configuration", nil)
	if err != nil {
		return "", ""
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", ""
	}
	defer drainAndClose(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", ""
	}
	var doc struct {
		PAREndpoint        string `json:"pushed_authorization_request_endpoint"`
		RevocationEndpoint string `json:"revocation_endpoint"`
	}
	if err := decodeJSONLimited(resp.Body, &doc); err != nil {
		return "", ""
	}
	return doc.PAREndpoint, doc.RevocationEndpoint
}

// Discovery 返回 discovery 信息。
func (c *Client) Discovery() Discovery { return *c.discovery }

// AuthCodeURL 生成授权 URL（含 PKCE challenge）。
//
// 这是「裸参数」形式，只适用于显式关闭了 PAR 强制的租户。租户默认强制 PAR，
// 生产路径请用 AuthCodeURLPushed。
func (c *Client) AuthCodeURL(state, codeChallenge string, nonce ...string) string {
	q := c.authorizeParams(state, codeChallenge, nonce...)
	return c.discovery.AuthorizationEndpoint + "?" + q.Encode()
}

// AuthCodeURLPushed 先向 PAR 端点推送授权参数，再用返回的 request_uri 构造
// 授权 URL（RFC 9126）。参数因此不进入浏览器地址栏，也不受 URL 长度限制。
func (c *Client) AuthCodeURLPushed(ctx context.Context, state, codeChallenge string, nonce ...string) (string, error) {
	if c.discovery.PAREndpoint == "" {
		return "", errors.New("sdk: provider does not advertise a pushed authorization request endpoint")
	}
	q := c.authorizeParams(state, codeChallenge, nonce...)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.discovery.PAREndpoint,
		strings.NewReader(q.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if c.cfg.ClientSecret != "" {
		// confidential client 必须认证；public client 只带 client_id。
		req.SetBasicAuth(url.QueryEscape(c.cfg.ClientID), url.QueryEscape(c.cfg.ClientSecret))
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer drainAndClose(resp.Body)
	var body struct {
		RequestURI string `json:"request_uri"`
		Error      string `json:"error"`
	}
	if err := decodeJSONLimited(resp.Body, &body); err != nil {
		return "", fmt.Errorf("sdk: par response: %w", err)
	}
	if resp.StatusCode != http.StatusCreated || body.RequestURI == "" {
		return "", fmt.Errorf("sdk: par rejected: %s (%d)", body.Error, resp.StatusCode)
	}
	ref := url.Values{}
	ref.Set("client_id", c.cfg.ClientID)
	ref.Set("request_uri", body.RequestURI)
	return c.discovery.AuthorizationEndpoint + "?" + ref.Encode(), nil
}

// authorizeParams 是两种授权形式共用的参数集合。
func (c *Client) authorizeParams(state, codeChallenge string, nonce ...string) url.Values {
	q := url.Values{}
	q.Set("client_id", c.cfg.ClientID)
	q.Set("redirect_uri", c.cfg.RedirectURI)
	scope := strings.TrimSpace(c.cfg.Scope)
	if scope == "" {
		scope = "openid profile"
	}
	q.Set("response_type", "code")
	q.Set("scope", scope)
	q.Set("state", state)
	if len(nonce) > 0 {
		q.Set("nonce", nonce[0])
	}
	if c.cfg.Resource != "" {
		q.Set("resource", c.cfg.Resource)
	}
	if codeChallenge != "" {
		q.Set("code_challenge", codeChallenge)
		q.Set("code_challenge_method", "S256")
	}
	return q
}

// TokenResponse 是 /token 响应。
type TokenResponse struct {
	IDTokenSubject   string         `json:"-"`
	IDTokenClaims    map[string]any `json:"-"`
	AccessToken      string         `json:"access_token"`
	TokenType        string `json:"token_type"`
	ExpiresIn        int    `json:"expires_in"`
	RefreshToken     string `json:"refresh_token,omitempty"`
	IDToken          string `json:"id_token,omitempty"`
	Scope            string `json:"scope,omitempty"`
	Error            string `json:"error,omitempty"`
	ErrorDescription string `json:"error_description,omitempty"`
}

// Exchange 用授权码换取 Token。
func (c *Client) Exchange(ctx context.Context, code, codeVerifier string, nonce ...string) (*TokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("client_id", c.cfg.ClientID)
	form.Set("redirect_uri", c.cfg.RedirectURI)
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}
	tokens, err := c.requestToken(ctx, form)
	if err != nil {
		return nil, err
	}
	if tokens.IDToken != "" {
		claims, err := c.verifiedIDToken(ctx, tokens.IDToken, nonce...)
		if err != nil {
			return nil, err
		}
		tokens.IDTokenSubject = claims.GetSubject()
		tokens.IDTokenClaims = idTokenClaimsMap(claims)
	} else if len(nonce) > 0 {
		return nil, errors.New("sdk: missing ID Token")
	}
	return tokens, nil
}

func idTokenClaimsMap(claims *standardo.IDTokenClaims) map[string]any {
	if claims == nil {
		return nil
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		return map[string]any{"sub": claims.GetSubject()}
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return map[string]any{"sub": claims.GetSubject()}
	}
	if out == nil {
		out = map[string]any{}
	}
	if _, ok := out["sub"]; !ok && claims.GetSubject() != "" {
		out["sub"] = claims.GetSubject()
	}
	return out
}

// ErrNoUserinfoEndpoint 表示 OIDC Discovery 文档未声明 userinfo_endpoint（仅 ID Token 模式）。
var ErrNoUserinfoEndpoint = errors.New("sdk: userinfo endpoint not advertised")

// Userinfo 用 Access Token 读取标准 userinfo 端点。
func (c *Client) Userinfo(ctx context.Context, accessToken string, subject ...string) (map[string]any, error) {
	if c.discovery.UserinfoEndpoint == "" {
		return nil, ErrNoUserinfoEndpoint
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.discovery.UserinfoEndpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer drainAndClose(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("sdk: userinfo failed (%d)", resp.StatusCode)
	}
	var claims map[string]any
	if err := decodeJSONLimited(resp.Body, &claims); err != nil {
		return nil, err
	}
	if len(subject) > 0 && (subject[0] == "" || claims["sub"] != subject[0]) {
		return nil, errors.New("sdk: userinfo subject does not match verified ID Token")
	}
	return claims, nil
}

// Refresh 用 Refresh Token 轮换获取新 Token；可选传入 requestID 以支持 C3 幂等重试。
func (c *Client) Refresh(ctx context.Context, refreshToken string, requestID ...string) (*TokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	form.Set("client_id", c.cfg.ClientID)
	if len(requestID) > 0 && strings.TrimSpace(requestID[0]) != "" {
		form.Set("request_id", strings.TrimSpace(requestID[0]))
	}
	tokens, err := c.requestToken(ctx, form)
	if err != nil {
		return nil, err
	}
	if tokens.IDToken != "" {
		if err := c.VerifyIDToken(ctx, tokens.IDToken); err != nil {
			return nil, err
		}
	}
	return tokens, nil
}

// ClientCredentials 使用 RFC 6749 client_credentials 换取机器主体访问令牌。
func (c *Client) ClientCredentials(ctx context.Context, scope string, resource ...string) (*TokenResponse, error) {
	if c.cfg.ClientSecret == "" {
		return nil, errors.New("sdk: client_secret is required for client_credentials")
	}
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	if strings.TrimSpace(scope) != "" {
		form.Set("scope", strings.TrimSpace(scope))
	} else if strings.TrimSpace(c.cfg.Scope) != "" {
		form.Set("scope", strings.TrimSpace(c.cfg.Scope))
	}
	res := c.cfg.Resource
	if len(resource) > 0 && strings.TrimSpace(resource[0]) != "" {
		res = strings.TrimSpace(resource[0])
	}
	if res != "" {
		form.Set("resource", res)
	}
	return c.requestToken(ctx, form)
}

// Revoke 按 RFC 7009 向 revocation_endpoint 撤销 access_token 或 refresh_token。
func (c *Client) Revoke(ctx context.Context, token string, tokenTypeHint ...string) error {
	endpoint := c.discovery.RevocationEndpoint
	if endpoint == "" {
		endpoint = strings.TrimRight(c.cfg.Issuer, "/") + "/oauth2/revoke"
	}
	form := url.Values{}
	form.Set("token", token)
	if len(tokenTypeHint) > 0 && strings.TrimSpace(tokenTypeHint[0]) != "" {
		form.Set("token_type_hint", strings.TrimSpace(tokenTypeHint[0]))
	}
	if c.cfg.ClientSecret == "" {
		form.Set("client_id", c.cfg.ClientID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if c.cfg.ClientSecret != "" {
		req.SetBasicAuth(url.QueryEscape(c.cfg.ClientID), url.QueryEscape(c.cfg.ClientSecret))
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer drainAndClose(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("sdk: revoke failed (%d)", resp.StatusCode)
	}
	return nil
}

func (c *Client) requestToken(ctx context.Context, form url.Values) (*TokenResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.discovery.TokenEndpoint,
		strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if c.cfg.ClientSecret != "" {
		req.SetBasicAuth(url.QueryEscape(c.cfg.ClientID), url.QueryEscape(c.cfg.ClientSecret))
	}
	if c.cfg.DPoP != nil {
		proof, err := c.cfg.DPoP.Proof(http.MethodPost, c.discovery.TokenEndpoint, "")
		if err != nil {
			return nil, err
		}
		req.Header.Set("DPoP", proof)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer drainAndClose(resp.Body)

	var tokens TokenResponse
	if err := decodeJSONLimited(resp.Body, &tokens); err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("sdk: token request failed (%d): %s", resp.StatusCode, tokens.ErrorDescription)
	}
	return &tokens, nil
}

func (c *Client) VerifyIDToken(ctx context.Context, token string, nonce ...string) error {
	_, err := c.verifiedIDToken(ctx, token, nonce...)
	return err
}

func (c *Client) verifiedIDToken(ctx context.Context, token string, nonce ...string) (*standardo.IDTokenClaims, error) {
	options := []rp.VerifierOption{}
	if len(nonce) > 0 {
		if nonce[0] == "" {
			return nil, errors.New("sdk: expected nonce must not be empty")
		}
		options = append(options, rp.WithNonce(func(context.Context) string { return nonce[0] }))
	}
	verifier := rp.NewIDTokenVerifier(c.cfg.Issuer, c.cfg.ClientID, c.keySet, options...)
	return rp.VerifyIDToken[*standardo.IDTokenClaims](ctx, token, verifier)
}

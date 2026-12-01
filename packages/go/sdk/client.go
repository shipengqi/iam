// Package sdk 提供 IAM OIDC 客户端 SDK。
// Discovery 使用 OpenID 认证的 zitadel/oidc 库，Token 流程用标准库实现以保持轻量。
package sdk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	Issuer       string // 如 https://auth.example.com
	ClientID     string
	ClientSecret string
	RedirectURI  string
	HTTPClient   *http.Client
}

// Client IAM OIDC 客户端。
type Client struct {
	cfg       Config
	http      *http.Client
	discovery *Discovery
}

// Discovery 是 OIDC discovery 文档的子集。
type Discovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
	EndSessionEndpoint    string `json:"end_session_endpoint"`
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
	return &Client{
		cfg: cfg, http: httpClient,
		discovery: &Discovery{
			Issuer: doc.Issuer, AuthorizationEndpoint: doc.AuthorizationEndpoint,
			TokenEndpoint: doc.TokenEndpoint, JWKSURI: doc.JwksURI,
			UserinfoEndpoint: doc.UserinfoEndpoint, EndSessionEndpoint: doc.EndSessionEndpoint,
		},
	}, nil
}

// Discovery 返回 discovery 信息。
func (c *Client) Discovery() Discovery { return *c.discovery }

// AuthCodeURL 生成授权 URL（含 PKCE challenge）。
func (c *Client) AuthCodeURL(state, codeChallenge string, nonce ...string) string {
	q := url.Values{}
	q.Set("client_id", c.cfg.ClientID)
	q.Set("redirect_uri", c.cfg.RedirectURI)
	q.Set("response_type", "code")
	q.Set("scope", "openid profile")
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
	return c.discovery.AuthorizationEndpoint + "?" + q.Encode()
}

// TokenResponse 是 /token 响应。
type TokenResponse struct {
	IDTokenSubject   string `json:"-"`
	AccessToken      string `json:"access_token"`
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
	} else if len(nonce) > 0 {
		return nil, errors.New("sdk: missing ID Token")
	}
	return tokens, nil
}

// Userinfo 用 Access Token 读取标准 userinfo 端点。
func (c *Client) Userinfo(ctx context.Context, accessToken string, subject ...string) (map[string]any, error) {
	if c.discovery.UserinfoEndpoint == "" {
		return nil, errors.New("sdk: userinfo endpoint not advertised")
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
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("sdk: userinfo failed (%d)", resp.StatusCode)
	}
	var claims map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&claims); err != nil {
		return nil, err
	}
	if len(subject) > 0 && (subject[0] == "" || claims["sub"] != subject[0]) {
		return nil, errors.New("sdk: userinfo subject does not match verified ID Token")
	}
	return claims, nil
}

// Refresh 用 Refresh Token 轮换获取新 Token。
func (c *Client) Refresh(ctx context.Context, refreshToken string) (*TokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	form.Set("client_id", c.cfg.ClientID)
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
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var tokens TokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tokens); err != nil {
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
	verifier := rp.NewIDTokenVerifier(c.cfg.Issuer, c.cfg.ClientID, rp.NewRemoteKeySet(c.http, c.discovery.JWKSURI), options...)
	return rp.VerifyIDToken[*standardo.IDTokenClaims](ctx, token, verifier)
}

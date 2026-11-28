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
)

// Config SDK 配置。
type Config struct {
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
func (c *Client) AuthCodeURL(state, codeChallenge string) string {
	q := url.Values{}
	q.Set("client_id", c.cfg.ClientID)
	q.Set("redirect_uri", c.cfg.RedirectURI)
	q.Set("response_type", "code")
	q.Set("scope", "openid profile")
	q.Set("state", state)
	if codeChallenge != "" {
		q.Set("code_challenge", codeChallenge)
		q.Set("code_challenge_method", "S256")
	}
	return c.discovery.AuthorizationEndpoint + "?" + q.Encode()
}

// TokenResponse 是 /token 响应。
type TokenResponse struct {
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
func (c *Client) Exchange(ctx context.Context, code, codeVerifier string) (*TokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("client_id", c.cfg.ClientID)
	form.Set("redirect_uri", c.cfg.RedirectURI)
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}
	return c.requestToken(ctx, form)
}

// Userinfo 用 Access Token 读取标准 userinfo 端点。
func (c *Client) Userinfo(ctx context.Context, accessToken string) (map[string]any, error) {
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
	return claims, nil
}

// Refresh 用 Refresh Token 轮换获取新 Token。
func (c *Client) Refresh(ctx context.Context, refreshToken string) (*TokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", refreshToken)
	form.Set("client_id", c.cfg.ClientID)
	return c.requestToken(ctx, form)
}

func (c *Client) requestToken(ctx context.Context, form url.Values) (*TokenResponse, error) {
	if c.cfg.ClientSecret != "" {
		form.Set("client_secret", c.cfg.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.discovery.TokenEndpoint,
		strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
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

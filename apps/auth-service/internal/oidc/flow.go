package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// CodeStore 存储授权码（一次性、短 TTL），生产可用 Redis。
type CodeStore interface {
	Save(ctx context.Context, code string, req AuthRequest, userID string, ttl time.Duration) error
	// Consume 取回并删除授权码（一次性）。
	Consume(ctx context.Context, code string) (AuthRequest, string, error)
}

// RefreshStore 存储 refresh token（轮换 + 重放检测），生产可用 Redis。
type RefreshStore interface {
	Save(ctx context.Context, token, userID, tenantID, clientID, sessionID string, policyVersion int64, ttl time.Duration) error
	// Rotate 校验旧 token 并轮换；返回新 token 与用户信息（含关联 SSO Session）。
	Rotate(ctx context.Context, token string) (newToken, userID, tenantID, clientID, sessionID string, policyVersion int64, err error)
	// Revoke 撤销 token（重放检测触发时撤销整个家族）。
	Revoke(ctx context.Context, token string) error
}

// AuthRequest 是 /authorize 的参数集合。
type AuthRequest struct {
	ClientID      string
	RedirectURI   string
	Scope         string
	State         string
	Nonce         string
	CodeChallenge string
	ResponseType  string
	TenantID      string
	SessionID     string // 签发授权码时关联的 SSO Session（用于 token 撤销）
}

// Validate 校验授权请求参数。
func (r AuthRequest) Validate() error {
	if r.ClientID == "" {
		return errors.New("client_id is required")
	}
	if r.RedirectURI == "" {
		return errors.New("redirect_uri is required")
	}
	if r.ResponseType != "code" {
		return errors.New("unsupported response_type")
	}
	if r.CodeChallenge == "" {
		return errors.New("code_challenge is required (PKCE)")
	}
	if len(r.CodeChallenge) != 43 {
		return errors.New("invalid code_challenge length")
	}
	return nil
}

// PKCE 工具函数。

// GenerateCodeVerifier 生成 43 字符的 code_verifier。
func GenerateCodeVerifier() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// CodeChallenge 由 verifier 计算 S256 challenge。
func CodeChallenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// VerifyPKCE 校验 code_verifier 是否匹配 challenge。
func VerifyPKCE(verifier, challenge string) bool {
	return CodeChallenge(verifier) == challenge
}

// ClaimsProvider 提供租户自定义声明（企业定制）；由租户配置读取器实现。
type ClaimsProvider interface {
	CustomClaims(ctx context.Context, tenantID string) (map[string]string, error)
}

// Flow 编排授权码流程。
type Flow struct {
	codes          CodeStore
	refresh        RefreshStore
	keys           *KeyManager
	claimsProvider ClaimsProvider
	codeTTL        time.Duration
	accessTTL      time.Duration
	refreshTTL     time.Duration
}

func NewFlow(codes CodeStore, refresh RefreshStore, keys *KeyManager) *Flow {
	return &Flow{
		codes: codes, refresh: refresh, keys: keys,
		codeTTL: 5 * time.Minute, accessTTL: 15 * time.Minute, refreshTTL: 7 * 24 * time.Hour,
	}
}

// SetClaimsProvider 注入租户自定义声明提供者；未注入时签发标准 claims。
func (f *Flow) SetClaimsProvider(provider ClaimsProvider) { f.claimsProvider = provider }

// Authorize 生成授权码并返回带 state 的回调 URL。
func (f *Flow) Authorize(ctx context.Context, req AuthRequest, userID string) (string, error) {
	if err := req.Validate(); err != nil {
		return "", fmt.Errorf("oidc: invalid authorize request: %w", err)
	}
	code, err := randomToken()
	if err != nil {
		return "", err
	}
	if err := f.codes.Save(ctx, code, req, userID, f.codeTTL); err != nil {
		return "", err
	}
	sep := "?"
	if strings.Contains(req.RedirectURI, "?") {
		sep = "&"
	}
	url := req.RedirectURI + sep + "code=" + code
	if req.State != "" {
		url += "&state=" + req.State
	}
	return url, nil
}

// Exchange 用授权码 + PKCE verifier 换取 token。
func (f *Flow) Exchange(ctx context.Context, code, verifier, clientID, redirectURI string) (*TokenResponse, error) {
	if code == "" || verifier == "" {
		return nil, errors.New("oidc: code and code_verifier are required")
	}
	req, userID, err := f.codes.Consume(ctx, code)
	if err != nil {
		return nil, fmt.Errorf("oidc: invalid or expired code: %w", err)
	}
	if req.ClientID != clientID {
		return nil, errors.New("oidc: client_id mismatch")
	}
	if req.RedirectURI != redirectURI {
		return nil, errors.New("oidc: redirect_uri mismatch")
	}
	if !VerifyPKCE(verifier, req.CodeChallenge) {
		return nil, errors.New("oidc: PKCE verification failed")
	}
	return f.issueTokens(ctx, userID, req.TenantID, clientID, req.SessionID)
}

// Refresh 用 refresh token 轮换获取新 token。
func (f *Flow) Refresh(ctx context.Context, token string) (*TokenResponse, error) {
	newToken, userID, tenantID, clientID, sid, pv, err := f.refresh.Rotate(ctx, token)
	if err != nil {
		return nil, fmt.Errorf("oidc: refresh failed: %w", err)
	}
	return f.issueTokensWithRefresh(ctx, userID, tenantID, clientID, sid, newToken, pv)
}

// TokenResponse 是 /token 端点响应。
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

func (f *Flow) issueTokens(ctx context.Context, userID, tenantID, clientID, sessionID string) (*TokenResponse, error) {
	refreshToken, err := randomToken()
	if err != nil {
		return nil, err
	}
	if err := f.refresh.Save(ctx, refreshToken, userID, tenantID, clientID, sessionID, 0, f.refreshTTL); err != nil {
		return nil, err
	}
	return f.issueTokensWithRefresh(ctx, userID, tenantID, clientID, sessionID, refreshToken, 0)
}

func (f *Flow) issueTokensWithRefresh(ctx context.Context, userID, tenantID, clientID, sessionID, refreshToken string, pv int64) (*TokenResponse, error) {
	var custom map[string]string
	if f.claimsProvider != nil {
		// 自定义声明属于增强信息；读取失败时降级为标准 token，不阻断登录。
		custom, _ = f.claimsProvider.CustomClaims(ctx, tenantID)
	}
	access, err := f.keys.Sign(TokenClaims{
		Subject: userID, Audience: clientID, TenantID: tenantID, PolicyVersion: pv,
		SessionID: sessionID, Custom: custom,
	}, f.accessTTL)
	if err != nil {
		return nil, err
	}
	idToken, err := f.keys.Sign(TokenClaims{
		Subject: userID, Audience: clientID, TenantID: tenantID, PolicyVersion: pv,
		SessionID: sessionID, Custom: custom,
	}, f.accessTTL)
	if err != nil {
		return nil, err
	}
	return &TokenResponse{
		AccessToken: access, TokenType: "Bearer", ExpiresIn: int(f.accessTTL.Seconds()),
		RefreshToken: refreshToken, IDToken: idToken,
	}, nil
}

func randomToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// --- 内存实现（测试用） ---

type MemoryCodeStore struct {
	mu    sync.Mutex
	codes map[string]codeEntry
}
type codeEntry struct {
	req    AuthRequest
	userID string
	exp    time.Time
}

func NewMemoryCodeStore() *MemoryCodeStore {
	return &MemoryCodeStore{codes: map[string]codeEntry{}}
}

func (s *MemoryCodeStore) Save(ctx context.Context, code string, req AuthRequest, userID string, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.codes[code] = codeEntry{req: req, userID: userID, exp: time.Now().Add(ttl)}
	return nil
}

func (s *MemoryCodeStore) Consume(ctx context.Context, code string) (AuthRequest, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.codes[code]
	if !ok || time.Now().After(entry.exp) {
		delete(s.codes, code)
		return AuthRequest{}, "", errors.New("code not found or expired")
	}
	delete(s.codes, code) // 一次性
	return entry.req, entry.userID, nil
}

type MemoryRefreshStore struct {
	mu     sync.Mutex
	tokens map[string]refreshEntry
	used   map[string]bool // 重放检测
}
type refreshEntry struct {
	userID, tenantID, clientID, sessionID string
	policyVersion                         int64
	exp                                   time.Time
}

func NewMemoryRefreshStore() *MemoryRefreshStore {
	return &MemoryRefreshStore{tokens: map[string]refreshEntry{}, used: map[string]bool{}}
}

func (s *MemoryRefreshStore) Save(ctx context.Context, token, userID, tenantID, clientID, sessionID string, pv int64, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[token] = refreshEntry{userID, tenantID, clientID, sessionID, pv, time.Now().Add(ttl)}
	return nil
}

func (s *MemoryRefreshStore) Rotate(ctx context.Context, token string) (newToken, userID, tenantID, clientID, sessionID string, pv int64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.tokens[token]
	if s.used[token] {
		// 重放检测：撤销该用户所有 token
		if ok {
			for t, e := range s.tokens {
				if e.userID == entry.userID {
					delete(s.tokens, t)
				}
			}
		}
		return "", "", "", "", "", 0, errors.New("refresh token replay detected")
	}
	if !ok || time.Now().After(entry.exp) {
		return "", "", "", "", "", 0, errors.New("refresh token not found or expired")
	}
	s.used[token] = true
	newToken, err = randomToken()
	if err != nil {
		return "", "", "", "", "", 0, err
	}
	s.tokens[newToken] = entry
	return newToken, entry.userID, entry.tenantID, entry.clientID, entry.sessionID, entry.policyVersion, nil
}

func (s *MemoryRefreshStore) Revoke(ctx context.Context, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.tokens, token)
	return nil
}

var (
	_ CodeStore    = (*MemoryCodeStore)(nil)
	_ RefreshStore = (*MemoryRefreshStore)(nil)
)

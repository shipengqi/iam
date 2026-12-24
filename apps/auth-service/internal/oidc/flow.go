package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/iam-platform/iam/packages/go/domain"
	"net/url"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// CodeStore 存储授权码（一次性、短 TTL），生产可用 Redis。
type CodeStore interface {
	Save(ctx context.Context, code string, req AuthRequest, userID string, ttl time.Duration) error
	// Consume 取回并删除授权码（一次性）。
	Consume(ctx context.Context, code string) (AuthRequest, string, error)
	// Inspect 在不消费的前提下读取交换前所需的协议绑定。它是 interface 的一部分，
	// 缺了它只能在每请求上暴露 503，而不是在装配期被发现。
	Inspect(ctx context.Context, code string) (AuthRequest, string, error)
}

// RefreshStore 存储 refresh token（轮换 + 重放检测），生产可用 Redis。
// 撤销状态不在本接口内另立真相源：Rotate 读侧查询 C3 user marker 并 fail-closed。
type RefreshStore interface {
	// Save 写入 token；issuedAt 必须是签发时刻（秒），供 C3 marker 做 iat 比较。
	Save(ctx context.Context, token, userID, tenantID, clientID, sessionID string,
		policyVersion int64, issuedAt int64, ttl time.Duration) error
	// Revoke 撤销单个 token（显式单 Token 范围，不触发 family 重放）。
	// 返回 true 表示本次调用新撤销了它；已撤销的 token 返回 false, nil。
	Revoke(ctx context.Context, token string) (bool, error)
	// Commit 按验证/准备/条件提交/回取顺序完成一次刷新。
	Commit(ctx context.Context, token, clientID, requestID, fingerprint string,
		prepare func(newToken string, facts RefreshFacts) (*TokenResponse, time.Time, error)) (*TokenResponse, error)
	// Inspect 读取刷新前必须复验的原始授权绑定，同样属于 interface 契约。
	Inspect(ctx context.Context, token string) (AuthRequest, error)
}

// AuthRequest 是 /authorize 的参数集合。
type AuthRequest struct {
	ClientID            string
	RedirectURI         string
	Scope               string
	State               string
	Nonce               string
	CodeChallenge       string
	CodeChallengeMethod string
	Resource            string
	ResponseType        string
	TenantID            string
	SessionID           string // 签发授权码时关联的 SSO Session（用于 token 撤销）
	FamilyID            string // 签发/刷新时关联的 Refresh family（用于链级撤销）
	CredentialVersion   int64
	// Methods、UserVerified 与 AuthTime 是原认证的真实事实，随授权码传到 Token 的 amr/acr/auth_time。
	// 它们不参与「是否已完成」的判定——那个判定在 /authorize 之前按当前策略做过。
	Methods      []string  `json:"methods,omitempty"`
	UserVerified bool      `json:"user_verified,omitempty"`
	AuthTime     time.Time `json:"auth_time,omitempty"`
	// CNFJKT 记录 DPoP 绑定公钥缩略图（RFC 9449 §5）；刷新路径据此校验同钥。
	CNFJKT string `json:"cnf_jkt,omitempty"`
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
	if r.CodeChallengeMethod != "S256" {
		return errors.New("code_challenge_method must be S256")
	}
	if !validChallenge(r.CodeChallenge) {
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
	return validVerifier(verifier) && validChallenge(challenge) && subtle.ConstantTimeCompare([]byte(CodeChallenge(verifier)), []byte(challenge)) == 1
}

// Flow 编排授权码流程。
//
// 自定义声明不再有独立的 ClaimsProvider 读取入口：它与地域/新鲜度判定一起
// 由 tenantadmission.Admit 返回，token 签发前必须经过这条唯一 seam。
type Flow struct {
	clients   ClientReader
	gate      credentialgate.Gate
	codes     CodeStore
	refresh   RefreshStore
	keys      *KeyManager
	admission tenantadmission.TenantAdmission
	codeTTL   time.Duration
	// idTTL 是 id_token 的固定寿命：它是「本次登录」的收据，不是会话凭据，
	// 因此不随租户的 token 策略变化。access/refresh 寿命逐次从已准入的
	// 租户配置读取，不存在进程级默认值可以覆盖它。
	idTTL time.Duration
}

// NewFlow 构造授权码流程。admission 与 clients 都是必需依赖：nil 属装配错误，启动期 panic。
func NewFlow(codes CodeStore, refresh RefreshStore, keys *KeyManager,
	admission tenantadmission.TenantAdmission, clients ClientReader) *Flow {
	if clients == nil {
		panic("oidc: client policy reader required")
	}
	return &Flow{
		codes: codes, refresh: refresh, keys: keys, gate: keys.Gate(),
		clients:   clients,
		admission: tenantadmission.MustAdmission(admission),
		codeTTL:   5 * time.Minute,
		idTTL:     15 * time.Minute,
	}
}

// admitForClaims 完成准入并返回已准入上下文。
// 这是签发前的唯一配置/地域入口：没有「未注入 seam 时用默认配置」的替代路径。
func (f *Flow) admitForClaims(ctx context.Context, tenantID string) (*tenantadmission.Admission, error) {
	return f.admission.Admit(ctx, tenantID)
}

// checkContext routes every issuance/refresh decision through the one gate.
// The two sentinel results keep the HTTP mapping (401 vs fail-closed 503)
// identical across all callers.
func (f *Flow) checkContext(ctx context.Context, op credentialgate.Operation, facts credentialgate.Facts) error {
	err := f.gate.Check(ctx, op, facts)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, credentialgate.ErrStateUnavailable):
		return response.NewAPIError(response.CodeStateUnavailable, "credential state unavailable", nil)
	default:
		return response.NewAPIError(response.CodeUnauthorized, "reauthentication required", nil)
	}
}

// Authorize 生成授权码并返回带 state 的回调 URL。
func (f *Flow) Authorize(ctx context.Context, req AuthRequest, userID string) (string, error) {
	if err := req.Validate(); err != nil {
		return "", fmt.Errorf("oidc: invalid authorize request: %w", err)
	}
	// 纵深防御：即便 HTTP 层已准入，Flow 自身也必须再准入一次，
	// 否则任何绕过 handler 的调用方都能直接签发授权码。
	// 拒绝错误原样上抛（精确 *APIError，不包 %w）。
	if _, err := f.admitForClaims(ctx, req.TenantID); err != nil {
		return "", err
	}
	if err := f.checkContext(ctx, credentialgate.OperationIssue, credentialgate.Facts{
		TenantID: req.TenantID, UserID: userID, ClientID: req.ClientID,
		SessionID: req.SessionID, FamilyID: req.FamilyID, Scope: req.Scope,
		Audience: req.Resource, Grant: "authorization_code", CredentialVersion: req.CredentialVersion,
	}); err != nil {
		return "", err
	}
	if req.Scope == "" {
		return "", ProtocolError("invalid_scope", "openid scope is required")
	}
	if req.Resource == "" {
		req.Resource = UserinfoAudience
	}
	client, err := f.client(ctx, req.TenantID, req.ClientID, "authorization_code", req.Scope, req.Resource, false)
	if err != nil {
		return "", err
	}
	if !client.AllowsRedirect(req.RedirectURI) {
		return "", ProtocolError("invalid_request", "redirect_uri is not registered")
	}
	code, err := randomToken()
	if err != nil {
		return "", err
	}
	if err := f.codes.Save(ctx, code, req, userID, f.codeTTL); err != nil {
		return "", err
	}
	return CallbackURL(req.RedirectURI, url.Values{"code": {code}, "state": {req.State}})
}

// Exchange 用授权码 + PKCE verifier 换取 token。
func (f *Flow) Exchange(ctx context.Context, code, verifier, clientID, redirectURI string) (*TokenResponse, error) {
	if code == "" || verifier == "" {
		return nil, errors.New("oidc: code and code_verifier are required")
	}
	req, _, err := f.codes.Inspect(ctx, code)
	if err != nil {
		return nil, err
	}
	if req.Validate() != nil || req.Scope == "" || req.Resource == "" {
		return nil, ProtocolError("invalid_grant", "authorization code lacks original protocol binding")
	}
	client, err := f.client(ctx, req.TenantID, clientID, "authorization_code", req.Scope, req.Resource, true)
	if err != nil {
		return nil, err
	}
	if req.ClientID != clientID || req.RedirectURI != redirectURI || !client.AllowsRedirect(redirectURI) || !VerifyPKCE(verifier, req.CodeChallenge) {
		return nil, ProtocolError("invalid_grant", "authorization code binding is invalid")
	}
	req, userID, err := f.codes.Consume(ctx, code)
	if err != nil {
		// 存储不可用等结构化错误必须保持精确 *APIError：
		// response.Fail 用 errors.As 解析，%w 包装的精确错误仍保留 fail-closed 503。
		var apiErr *response.APIError
		if errors.As(err, &apiErr) {
			return nil, apiErr
		}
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
	if err := f.checkContext(ctx, credentialgate.OperationIssue, credentialgate.Facts{
		TenantID: req.TenantID, UserID: userID, ClientID: clientID,
		SessionID: req.SessionID, FamilyID: req.FamilyID, Scope: req.Scope,
		Audience: req.Resource, Grant: "authorization_code", CredentialVersion: req.CredentialVersion,
	}); err != nil {
		return nil, err
	}
	return f.issueTokens(withAuthorization(domain.WithCredentialVersion(ctx, req.CredentialVersion), req), userID, req.TenantID, clientID, req.SessionID, req.Nonce)
}

// Refresh 用 refresh token 轮换获取新 token。
func (f *Flow) Refresh(ctx context.Context, token string) (*TokenResponse, error) {
	req, err := f.refresh.Inspect(ctx, token)
	if err != nil {
		// 凭证失效必须先折叠成 401，SDK 才会清本地 token 重新登录。
		if errors.Is(err, ErrRefreshInvalid) {
			return nil, response.NewAPIError(response.CodeUnauthorized, "refresh token invalid", nil)
		}
		return nil, err
	}
	if req.Scope == "" || req.Resource == "" {
		return nil, ProtocolError("invalid_grant", "refresh lacks original grant binding; reauthenticate")
	}
	client, err := f.client(ctx, req.TenantID, req.ClientID, "refresh_token", req.Scope, req.Resource, true)
	if err != nil {
		return nil, err
	}
	if err := client.Check("authorization_code", req.Scope, req.Resource); err != nil {
		return nil, err
	}
	if !client.AllowsRedirect(req.RedirectURI) {
		return nil, ProtocolError("invalid_grant", "original redirect is no longer registered")
	}
	// RFC 9449 §5：DPoP 绑定的 refresh token 刷新时必须出示匹配原公钥的 DPoP 证明，
	// 不得降级为 Bearer 或换绑其他密钥。
	if req.CNFJKT != "" {
		dpopJKT := DPoPJKTFromContext(ctx)
		if dpopJKT == "" || subtle.ConstantTimeCompare([]byte(req.CNFJKT), []byte(dpopJKT)) != 1 {
			return nil, ProtocolError("invalid_dpop_proof", "DPoP proof does not match bound refresh token key")
		}
	}
	ctx = withAuthorization(ctx, req)
	requestID, fingerprint := refreshRequestFromContext(ctx)
	clientID := ClientIDFromContext(ctx)
	tokens, err := f.refresh.Commit(ctx, token, clientID, requestID, fingerprint,
		func(newToken string, facts RefreshFacts) (*TokenResponse, time.Time, error) {
			// 准备阶段在条件提交之前完成准入与签名；任何失败都不消费旧 token。
			adm, err := f.admitForClaims(ctx, facts.TenantID)
			if err != nil {
				return nil, time.Time{}, err
			}
			auth := facts.Auth
			auth.FamilyID = facts.FamilyID
			// 新 access 的寿命取当前租户策略；refresh 的到期时间沿用原记录
			// （绝对寿命），所以这里不需要也不允许重算 refresh TTL。
			return f.signTokens(ctx, adm, facts.UserID, facts.TenantID,
				facts.ClientID, facts.SessionID, newToken, facts.PolicyVersion, "",
				facts.CredentialVersion, auth)
		})
	if err != nil {
		// 撤销/提交状态不可用等结构化错误保持精确 *APIError（fail-closed 503）；
		// 凭证失效返回 401；并发/窗口过期用标准 OAuth 错误，不能误判为 family 重放。
		var apiErr *response.APIError
		if errors.As(err, &apiErr) {
			return nil, apiErr
		}
		var oauth *OAuthError
		if errors.As(err, &oauth) {
			return nil, oauth
		}
		switch {
		case errors.Is(err, ErrRefreshInvalid):
			return nil, response.NewAPIError(response.CodeUnauthorized, "refresh token invalid", nil)
		case errors.Is(err, ErrRefreshConflict):
			return nil, ProtocolError("invalid_request", "concurrent refresh request; retry with current token state")
		case errors.Is(err, ErrRefreshResultExpired), errors.Is(err, ErrRefreshSuperseded):
			return nil, ProtocolError("invalid_grant", "refresh result expired or superseded; resume latest state or reauthenticate")
		}
		return nil, fmt.Errorf("oidc: refresh failed: %w", err)
	}
	return tokens, nil
}

// InspectRefreshToken 返回 refresh token 的原始授权绑定（租户与 client 归属），
// 供 RFC 7009 撤销端点做归属校验。未知/过期 token 返回 ErrRefreshInvalid；
// 存储不可用返回精确 *APIError，调用方必须把它与「token 不属于我」区分开。
// 已撤销但未过期的 token 仍会返回绑定：撤销端点要靠它判断归属，才谈得上幂等。
func (f *Flow) InspectRefreshToken(ctx context.Context, token string) (AuthRequest, error) {
	if token == "" {
		return AuthRequest{}, errRefreshTokenNotFound
	}
	return f.refresh.Inspect(ctx, token)
}

// RevokeRefreshToken 撤销单个 refresh token：只写该 token 的 Revoked 标记，
// 不消费、不轮换、不扩大到 family，因此撤销后重试仍然幂等。
// 返回 true 表示本次调用新撤销了它，已撤销的 token 返回 false。
func (f *Flow) RevokeRefreshToken(ctx context.Context, token string) (bool, error) {
	if token == "" {
		return false, errRefreshTokenNotFound
	}
	return f.refresh.Revoke(ctx, token)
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

func (f *Flow) issueTokens(ctx context.Context, userID, tenantID, clientID, sessionID, nonce string) (*TokenResponse, error) {
	// 准入前置：跨区/状态不可用时不保存 refresh token，也不签任何 token。
	adm, err := f.admitForClaims(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	// policy_version 的唯一来源是已准入上下文：签发与 refresh 记录使用同一个值，
	// 不得退化为 0（否则刷新路径会永久丢失 pv）。
	pv := adm.PolicyVersion()
	refreshToken, err := randomToken()
	if err != nil {
		return nil, err
	}
	auth := authorizationFromContext(ctx)
	auth.FamilyID = refreshToken
	// refresh 寿命逐次取自租户策略：这条记录一旦写入，其到期时间就是该轮换链的
	// 绝对上限，后续轮换沿用原值，不会因为改配置而延长已存在的会话。
	if err := f.refresh.Save(WithRefreshFamily(ctx, refreshToken), refreshToken, userID, tenantID, clientID, sessionID,
		pv, time.Now().Unix(), adm.Config().Auth.Token.RefreshTTL()); err != nil {
		return nil, err
	}
	resp, _, err := f.signTokens(ctx, adm, userID, tenantID, clientID, sessionID, refreshToken, pv, nonce, domain.CredentialVersionFromContext(ctx), auth)
	return resp, err
}

// signTokens 只负责签发：地域与配置新鲜度由准入保证，这里只从已准入上下文取值，
// 不再自行读库、也不做降级判断。
//
// access 的寿命来自已准入的租户策略，id_token 的寿命是固定值；两者刻意独立，
// 因为 id_token 是登录收据而非会话凭据。返回值第二项是 access 的绝对到期时间，
// 供刷新结果回取按剩余寿命回算 ExpiresIn，避免把旧结果当成新寿命交付。
func (f *Flow) signTokens(ctx context.Context, adm *tenantadmission.Admission, userID, tenantID, clientID, sessionID, refreshToken string, pv int64, nonce string, cv int64, authorization AuthRequest) (*TokenResponse, time.Time, error) {
	resource := authorization.Resource
	if resource == "" {
		resource = UserinfoAudience
	}
	audiences := []string{resource}
	if resource != UserinfoAudience && contains(strings.Fields(authorization.Scope), "openid") {
		audiences = append(audiences, UserinfoAudience)
	}
	accessTTL := adm.Config().Auth.Token.AccessTTL()
	accessExpiry := time.Now().Add(accessTTL)
	// jkt 同时决定 cnf 与 token_type：DPoP-bound token 必须以 "DPoP" 交付，
	// 否则客户端会按 Bearer 使用，资源端再也收不到持有证明。
	jkt := DPoPJKTFromContext(ctx)
	access, err := f.keys.SignWithContext(ctx, TokenClaims{
		Subject: userID, Audience: resource, Audiences: audiences, ClientID: clientID, Scope: authorization.Scope, Purpose: "access", TenantID: tenantID, PolicyVersion: pv,
		SessionID: sessionID, FamilyID: authorization.FamilyID, Custom: adm.CustomClaims(), CredentialVersion: cv,
		AMR: authorization.Methods, UserVerified: authorization.UserVerified, AuthTime: unixOrZero(authorization.AuthTime),
		CNFJKT: jkt,
	}, accessTTL)
	if err != nil {
		return nil, time.Time{}, err
	}
	var idToken string
	if contains(strings.Fields(authorization.Scope), "openid") {
		idToken, err = f.keys.SignWithContext(ctx, TokenClaims{
			Subject: userID, Audience: clientID, TenantID: tenantID, PolicyVersion: pv,
			SessionID: sessionID, FamilyID: authorization.FamilyID, Nonce: nonce, Purpose: "id", Custom: adm.CustomClaims(), CredentialVersion: cv,
			AMR: authorization.Methods, UserVerified: authorization.UserVerified, AuthTime: unixOrZero(authorization.AuthTime),
		}, f.idTTL)
		if err != nil {
			return nil, time.Time{}, err
		}
	}
	return &TokenResponse{
		AccessToken: access, TokenType: TokenTypeFor(jkt), ExpiresIn: int(accessTTL.Seconds()),
		RefreshToken: refreshToken, IDToken: idToken, Scope: authorization.Scope,
	}, accessExpiry, nil
}

// tokenTypeFor 是 token_type 的唯一判定口径：有 cnf.jkt 就是 DPoP，
// 没有才是 Bearer。签发与 introspect 回读都必须用它，避免两处各写一份。
func TokenTypeFor(jkt string) string {
	if jkt != "" {
		return "DPoP"
	}
	return "Bearer"
}

func randomToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// unixOrZero 把认证时间转成秒级 claim；零值表示没有可信时间，不写该 claim。
func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

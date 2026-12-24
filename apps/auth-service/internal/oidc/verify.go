package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"

	"github.com/lestrrat-go/jwx/v3/jwt"
)

// VerifyToken 用 JWKS 公钥验证 JWT 签名与 exp claims，并检查即时撤销状态。
// 业务系统 SDK 使用相同逻辑本地验签；需要即时撤销时必须回调 auth-service。
func (m *KeyManager) verify(ctx context.Context, token string, purpose, audience string) (TokenClaims, error) {
	return m.verifyWithOptions(ctx, token, purpose, audience, false, false)
}

func (m *KeyManager) verifyWithOptions(ctx context.Context, token string, purpose, audience string, allowExpired, skipGate bool) (TokenClaims, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	// 1. 解析 header 拿 kid（jwx 的 WithKeySet 需要知道用哪个 key，这里显式提取）
	parts := splitToken(token)
	if len(parts) != 3 {
		return TokenClaims{}, errors.New("oidc: invalid token format")
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return TokenClaims{}, err
	}
	if err := json.Unmarshal(hb, &header); err != nil {
		return TokenClaims{}, err
	}
	if header.Alg != "RS256" {
		return TokenClaims{}, errors.New("oidc: unsupported alg")
	}
	var tokenHeader map[string]any
	if err := json.Unmarshal(hb, &tokenHeader); err != nil {
		return TokenClaims{}, err
	}
	expectedType := "at+jwt"
	if purpose == "id" {
		expectedType = "JWT"
	}
	if tokenHeader["typ"] != expectedType {
		return TokenClaims{}, errors.New("oidc: unexpected token purpose")
	}

	// tid 从未验签 payload 读出，仅作选择租户密钥环的索引提示。
	// 篡改它只会选错环导致 kid 不存在而拒绝，不能绕过验签。
	var hint struct {
		TenantID string `json:"tid"`
	}
	pb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return TokenClaims{}, err
	}
	if err := json.Unmarshal(pb, &hint); err != nil {
		return TokenClaims{}, err
	}
	// 内存环里没有该 kid 时回库重载一次：多副本部署下新租户的 key 由另一台
	// 实例生成，不重载就会把合法的 token 判成未知 kid。重载仍缺失才拒绝。
	if !m.HasTenantKey(hint.TenantID, header.Kid) {
		if err := m.reloadForUnknownKid(ctx, hint.TenantID, header.Kid); err != nil {
			return TokenClaims{}, err
		}
	}
	if !m.HasTenantKey(hint.TenantID, header.Kid) {
		return TokenClaims{}, errors.New("oidc: unknown kid for tenant")
	}

	// 2. 用 jwx 验签并解析 claims（密码学细节交给成熟库）
	tok, err := jwt.Parse([]byte(token),
		jwt.WithKeySet(m.publicSetForTenant(hint.TenantID, header.Kid)),
		jwt.WithValidate(false),
	)
	if err != nil {
		return TokenClaims{}, err
	}

	var claims TokenClaims
	_ = tok.Get("token_use", &claims.Purpose)
	_ = tok.Get("client_id", &claims.ClientID)
	_ = tok.Get("scope", &claims.Scope)
	claims.Audiences, _ = tok.Audience()
	if claims.Purpose != purpose {
		return TokenClaims{}, errors.New("oidc: unexpected token purpose")
	}
	if audience != "" && !contains(claims.Audiences, audience) {
		return TokenClaims{}, errors.New("oidc: unexpected audience")
	}
	_ = tok.Get("iss", &claims.Issuer)
	claims.Subject, _ = tok.Subject()
	_ = tok.Get("actor_type", &claims.ActorType)
	_ = tok.Get("acr", &claims.ACR)
	var cnf map[string]any
	if err := tok.Get("cnf", &cnf); err == nil {
		if jkt, ok := cnf["jkt"].(string); ok {
			claims.CNFJKT = jkt
		}
	}
	if aud, _ := tok.Audience(); len(aud) > 0 {
		claims.Audience = aud[0]
	}
	if exp, ok := tok.Expiration(); ok {
		claims.Expires = exp.Unix()
	}
	if iat, ok := tok.IssuedAt(); ok {
		claims.IssuedAt = iat.Unix()
	}
	_ = tok.Get("tid", &claims.TenantID)
	_ = tok.Get("org_id", &claims.OrgID)
	_ = tok.Get("jti", &claims.JTI)
	_ = tok.Get("sid", &claims.SessionID)
	_ = tok.Get("fid", &claims.FamilyID)
	_ = tok.Get("nonce", &claims.Nonce)
	var custom map[string]any
	if err := tok.Get("custom", &custom); err == nil {
		claims.Custom = map[string]string{}
		for key, value := range custom {
			if text, ok := value.(string); ok {
				claims.Custom[key] = text
			}
		}
	}
	var pv float64
	var cv float64
	if err := tok.Get("cv", &cv); err == nil {
		claims.CredentialVersion = int64(cv)
	}
	if err := tok.Get("pv", &pv); err == nil {
		claims.PolicyVersion = int64(pv)
	}
	var roles []string
	if err := tok.Get("roles", &roles); err == nil {
		claims.Roles = roles
	}

	// iss 必须与本发签者一致：验签用的公钥虽来自本地 JWKS，仍要阻断跨部署/跨环境的
	// 同 kid token 混用（例如测试环境与生产共用密钥材料时的越权）。
	if claims.Issuer == "" || claims.Issuer != m.IssuerForTenant(claims.TenantID) {
		return TokenClaims{}, fmt.Errorf("oidc: unexpected issuer %q", claims.Issuer)
	}
	// Purpose and audience were checked above against the verifier's controlled policy.

	if claims.IssuedAt <= 0 || claims.IssuedAt > time.Now().Unix()+30 || (!allowExpired && claims.Expires <= time.Now().Unix()) {
		return TokenClaims{}, ErrTokenExpired
	}
	if claims.Subject == "" || len(claims.Audiences) == 0 {
		return TokenClaims{}, errors.New("oidc: missing required claims")
	}
	if skipGate {
		return claims, nil
	}
	// 机器主体的 subject 是 service account，不是 users 表中的账号：必须把
	// actor_type 与 grant 一起带给门禁，否则门禁会按用户代际去查 users 并判
	// 定已撤销，使全部 client_credentials token 验签失败。此处与 SignWithContext
	// 使用同一份推导，签发与验签不能对同一事实给出相反结论。
	grant := "authorization_code"
	if claims.ActorType == credentialgate.ActorService {
		grant = "client_credentials"
	}
	if err := m.gate.Check(ctx, credentialgate.OperationVerify, credentialgate.Facts{
		TenantID: claims.TenantID, UserID: claims.Subject, ClientID: claims.ClientID,
		SessionID: claims.SessionID, FamilyID: claims.FamilyID, JTI: claims.JTI,
		Scope: claims.Scope, Audience: claims.Audience, Grant: grant,
		ActorType:         claims.ActorType,
		CredentialVersion: claims.CredentialVersion, IssuedAt: claims.IssuedAt,
	}); err != nil {
		if errors.Is(err, credentialgate.ErrStateUnavailable) {
			return TokenClaims{}, ErrRevocationUnavailable
		}
		if errors.Is(err, credentialgate.ErrAccountDisabled) {
			return TokenClaims{}, fmt.Errorf("%w: %w", ErrAccountDisabled, ErrTokenRevoked)
		}
		return TokenClaims{}, ErrTokenRevoked
	}
	return claims, nil
}

// VerifyToken is the resource verifier used by RPC and protected self-service.
// Its expected audience is server configuration, never request input.
func (m *KeyManager) VerifyToken(ctx context.Context, token string) (TokenClaims, error) {
	return m.verify(ctx, token, "access", m.resourceAudience)
}
func (m *KeyManager) VerifyAccessToken(ctx context.Context, token, audience string) (TokenClaims, error) {
	if audience == "" {
		return TokenClaims{}, errors.New("oidc: expected audience required")
	}
	return m.verify(ctx, token, "access", audience)
}

// VerifyAccessTokenAnyAudience 验签一次并返回 claims，不做 audience 过滤。
// 调用方必须自行确认 claims.Audiences 与自己登记的 audience 有交集：
// 逐个 audience 重复调用 VerifyAccessToken 会把同一份 RSA 验签重做 N 次。
func (m *KeyManager) VerifyAccessTokenAnyAudience(ctx context.Context, token string) (TokenClaims, error) {
	return m.verify(ctx, token, "access", "")
}
func (m *KeyManager) VerifyIDToken(ctx context.Context, token, clientID string) (TokenClaims, error) {
	if clientID == "" {
		return TokenClaims{}, errors.New("oidc: expected RP required")
	}
	return m.verify(ctx, token, "id", clientID)
}

// VerifyIDTokenHint 按 OIDC RP-Initiated Logout 1.0 §2 校验登出提示：
// 必须验证 RS256 签名、typ、purpose=id、issuer 与 client audience，但允许
// 超过 15 分钟固定寿命的过期 id_token_hint（以及幂等重试时已撤销的会话）。
func (m *KeyManager) VerifyIDTokenHint(ctx context.Context, token, clientID string) (TokenClaims, error) {
	if clientID == "" {
		return TokenClaims{}, errors.New("oidc: expected RP required")
	}
	return m.verifyWithOptions(ctx, token, "id", clientID, true, true)
}

// UnverifiedTenantID 只从未验签 payload 读取 tid，用作「去哪个租户的密钥环验签」
// 与「去哪个租户认证调用方」的索引提示。篡改它只会导致验签或调用方认证失败，
// 不会被当作已授权租户使用。
func UnverifiedTenantID(token string) (string, error) {
	parts := splitToken(token)
	if len(parts) != 3 {
		return "", errors.New("oidc: invalid token format")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", err
	}
	var hint struct {
		TenantID string `json:"tid"`
	}
	if err := json.Unmarshal(payload, &hint); err != nil {
		return "", err
	}
	return strings.TrimSpace(hint.TenantID), nil
}

func splitToken(token string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(token); i++ {
		if token[i] == '.' {
			parts = append(parts, token[start:i])
			start = i + 1
		}
	}
	parts = append(parts, token[start:])
	return parts
}

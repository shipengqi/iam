package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

// VerifyToken 用 JWKS 公钥验证 JWT 签名与 exp claims，并检查即时撤销状态。
// 业务系统 SDK 使用相同逻辑本地验签；需要即时撤销时必须回调 auth-service。
func (m *KeyManager) VerifyToken(ctx context.Context, token string) (TokenClaims, error) {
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

	m.mu.RLock()
	key, ok := m.public.LookupKeyID(header.Kid)
	m.mu.RUnlock()
	if !ok {
		return TokenClaims{}, errors.New("oidc: unknown kid")
	}

	// 2. 用 jwx 验签并解析 claims（密码学细节交给成熟库）
	tok, err := jwt.Parse([]byte(token),
		jwt.WithKeySet(m.publicSetForKey(header.Kid)),
		jwt.WithValidate(false),
	)
	if err != nil {
		return TokenClaims{}, err
	}
	_ = key

	var claims TokenClaims
	_ = tok.Get("iss", &claims.Issuer)
	claims.Subject, _ = tok.Subject()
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
	if claims.Issuer == "" || claims.Issuer != m.issuer {
		return TokenClaims{}, fmt.Errorf("oidc: unexpected issuer %q", claims.Issuer)
	}
	// aud 未校验：VerifyToken 调用方不传 expected audience，client_id 是租户级的且
	// KeyManager 无 tenant 上下文；未来需在调用方传入期望 audience 后接入。

	if claims.Expires < time.Now().Unix() {
		return TokenClaims{}, errors.New("oidc: token expired")
	}
	if err := m.CheckGeneration(ctx, claims.TenantID, claims.Subject, claims.CredentialVersion); err != nil {
		var api *response.APIError
		if errors.As(err, &api) && api.Code == response.CodeStateUnavailable {
			return TokenClaims{}, ErrRevocationUnavailable
		}
		return TokenClaims{}, ErrTokenRevoked
	}
	if m.revocations != nil {
		revoked, err := m.revocations.IsRevoked(ctx, claims)
		if err != nil {
			return TokenClaims{}, fmt.Errorf("%w: %v", ErrRevocationUnavailable, err)
		}
		if revoked {
			return TokenClaims{}, ErrTokenRevoked
		}
	}
	return claims, nil
}

// publicSetForKey 构造只含指定 kid 的公钥集合，供 jwt.Parse 按 kid 验签。
func (m *KeyManager) publicSetForKey(kid string) jwk.Set {
	m.mu.RLock()
	defer m.mu.RUnlock()
	set := jwk.NewSet()
	if k, ok := m.public.LookupKeyID(kid); ok {
		_ = set.AddKey(k)
	}
	return set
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

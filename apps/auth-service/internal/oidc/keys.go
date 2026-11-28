// Package oidc 实现 OIDC Provider 核心：RSA 密钥环、JWT 签发与 JWKS 输出。
// JWT/JWK 底层使用 lestrrat-go/jwx/v3（OIDC 认证库 zitadel/oidc、fosite 的同类依赖）。
package oidc

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

// KeyManager 管理签名密钥环，支持轮换（多 key 并存，按 kid 区分）。
type KeyManager struct {
	mu          sync.RWMutex
	private     map[string]jwk.Key        // kid → 私钥 JWK（签名用）
	rawPub      map[string]*rsa.PublicKey // kid → 公钥（验签用，避免 Export 类型问题）
	public      jwk.Set                   // 公钥集合（JWKS 输出）
	current     string
	issuer      string
	revocations RevocationStore // 可选：设置后 VerifyToken 会检查即时撤销状态
}

func NewKeyManager(issuer string) *KeyManager {
	return &KeyManager{
		private: map[string]jwk.Key{},
		rawPub:  map[string]*rsa.PublicKey{},
		public:  jwk.NewSet(),
		issuer:  issuer,
	}
}

// GenerateKey 生成新密钥并设为当前签名密钥（保留旧密钥供 JWKS 验证历史 token）。
func (m *KeyManager) GenerateKey() (kid string, err error) {
	raw, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", err
	}
	priv, err := jwk.Import(raw)
	if err != nil {
		return "", err
	}
	kid = fmt.Sprintf("k_%d", time.Now().UnixMilli())
	if err := priv.Set(jwk.KeyIDKey, kid); err != nil {
		return "", err
	}
	if err := priv.Set(jwk.AlgorithmKey, jwa.RS256().String()); err != nil {
		return "", err
	}
	pub, err := jwk.PublicKeyOf(priv)
	if err != nil {
		return "", err
	}
	if err := pub.Set(jwk.AlgorithmKey, jwa.RS256().String()); err != nil {
		return "", err
	}
	if err := pub.Set(jwk.KeyUsageKey, "sig"); err != nil {
		return "", err
	}

	m.mu.Lock()
	m.private[kid] = priv
	m.rawPub[kid] = &raw.PublicKey
	_ = m.public.AddKey(pub)
	m.current = kid
	m.mu.Unlock()
	return kid, nil
}

// CurrentKey 返回当前签名密钥。
func (m *KeyManager) CurrentKey() (string, jwk.Key, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.current == "" {
		return "", nil, fmt.Errorf("oidc: no signing key")
	}
	return m.current, m.private[m.current], nil
}

// GetKey 按 kid 查找公钥（验签用）。
func (m *KeyManager) GetKey(kid string) (*rsa.PublicKey, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	raw, ok := m.rawPub[kid]
	return raw, ok
}

// JWKS 返回标准 JSON Web Key Set（由 jwx 处理 n/e 编码）。
func (m *KeyManager) JWKS() ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return json.Marshal(m.public)
}

// TokenClaims 是签发的 ID/Access Token 中的标准 claims。
type TokenClaims struct {
	Issuer        string            `json:"iss"`
	Subject       string            `json:"sub"`
	Audience      string            `json:"aud"`
	Expires       int64             `json:"exp"`
	IssuedAt      int64             `json:"iat"`
	TenantID      string            `json:"tid,omitempty"`
	Roles         []string          `json:"roles,omitempty"`
	OrgID         string            `json:"org_id,omitempty"`
	PolicyVersion int64             `json:"pv,omitempty"`
	JTI           string            `json:"jti,omitempty"`    // token 唯一 ID，用于单点撤销
	SessionID     string            `json:"sid,omitempty"`    // 关联的 SSO Session，用于会话级撤销
	Custom        map[string]string `json:"custom,omitempty"` // 租户自定义声明（企业定制）
}

// SetRevocationStore 注入撤销状态存储；未注入时只做本地验签（向后兼容）。
func (m *KeyManager) SetRevocationStore(store RevocationStore) {
	m.revocations = store
}

// RevocationStore 返回当前注入的撤销存储（便于 HTTP 层撤销 token）。
func (m *KeyManager) RevocationStore() RevocationStore { return m.revocations }

// Sign 签发 RS256 JWT，jwx 自动处理签名与 kid header。
func (m *KeyManager) Sign(claims TokenClaims, ttl time.Duration) (string, error) {
	kid, key, err := m.CurrentKey()
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	if claims.Issuer == "" {
		claims.Issuer = m.issuer
	}
	if claims.IssuedAt == 0 {
		claims.IssuedAt = now.Unix()
	}
	if claims.Expires == 0 {
		claims.Expires = now.Add(ttl).Unix()
	}
	if claims.JTI == "" {
		buf := make([]byte, 24)
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		claims.JTI = base64.RawURLEncoding.EncodeToString(buf)
	}

	tok := jwt.New()
	// aud 必须是 []string，jwx 的 Audience() 读取的是列表类型
	values := map[string]any{
		"iss": claims.Issuer, "sub": claims.Subject,
		"aud": []string{claims.Audience},
		"exp": claims.Expires, "iat": claims.IssuedAt,
	}
	if claims.TenantID != "" {
		values["tid"] = claims.TenantID
	}
	if claims.OrgID != "" {
		values["org_id"] = claims.OrgID
	}
	if claims.PolicyVersion > 0 {
		values["pv"] = claims.PolicyVersion
	}
	if len(claims.Roles) > 0 {
		values["roles"] = claims.Roles
	}
	values["jti"] = claims.JTI
	if claims.SessionID != "" {
		values["sid"] = claims.SessionID
	}
	if len(claims.Custom) > 0 {
		values["custom"] = claims.Custom
	}
	for k, v := range values {
		if err := tok.Set(k, v); err != nil {
			return "", err
		}
	}

	_ = kid // kid 已设置在 JWK 上，jwx 签名时自动带出
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256(), key))
	if err != nil {
		return "", err
	}
	return string(signed), nil
}

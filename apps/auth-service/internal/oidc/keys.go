// Package oidc 实现 OIDC Provider 核心：RSA 密钥环、JWT 签发与 JWKS 输出。
// JWT/JWK 底层使用 lestrrat-go/jwx/v3（OIDC 认证库 zitadel/oidc、fosite 的同类依赖）。
package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

// KeyManager 管理签名密钥环，支持轮换（多 key 并存，按 kid 区分）。
type KeyManager struct {
	mu               sync.RWMutex
	private          map[string]jwk.Key         // kid → 私钥 JWK（签名用）
	rawPriv          map[string]*rsa.PrivateKey // kid → 原始私钥（导出 PEM 用）
	rawPub           map[string]*rsa.PublicKey  // kid → 公钥（验签用，避免 Export 类型问题）
	public           jwk.Set                    // 公钥集合（JWKS 输出）
	current          string
	issuer           string
	resourceAudience string
	gate             credentialgate.Gate
}

// NewKeyManager builds the keyring around one credential gate. The gate owns
// generation, client policy and revocation; there is no constructor that turns
// those checks off.
func NewKeyManager(issuer string, gate credentialgate.Gate, audience ...string) *KeyManager {
	if gate == nil {
		panic("oidc: credential gate required")
	}
	var resourceAudience string
	if len(audience) > 0 {
		resourceAudience = audience[0]
	}
	return &KeyManager{
		private:          map[string]jwk.Key{},
		rawPriv:          map[string]*rsa.PrivateKey{},
		rawPub:           map[string]*rsa.PublicKey{},
		public:           jwk.NewSet(),
		issuer:           issuer,
		gate:             gate,
		resourceAudience: resourceAudience,
	}
}

func (m *KeyManager) Gate() credentialgate.Gate { return m.gate }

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
	m.rawPriv[kid] = raw
	m.rawPub[kid] = &raw.PublicKey
	_ = m.public.AddKey(pub)
	m.current = kid
	m.mu.Unlock()
	return kid, nil
}

// KeyRecord 是持久化层的密钥记录（不依赖 GORM/DB，便于测试注入）。
// PrivatePEM / PublicPEM 分别为 PKCS#8 与 PKIX 的 PEM 文本；
// PrivatePEM 在落库前由调用方经 platform/secret 加密。
type KeyRecord struct {
	Kid        string
	PrivatePEM string
	PublicPEM  string
	Status     string // active / retired
	Version    int64
}

// ImportKeys 从持久化记录恢复密钥环，并把 status=active 的 key 设为当前签名密钥。
// 多实例启动时都调用它，即可共享同一把 DB 中的 active key——这是 auth-service
// 水平扩展的前提（各实例签发/验签使用相同密钥）。
func (m *KeyManager) ImportKeys(records []KeyRecord) error {
	if len(records) == 0 {
		return fmt.Errorf("oidc: no key records to import")
	}
	active := ""
	for _, rec := range records {
		block, _ := pem.Decode([]byte(rec.PrivatePEM))
		if block == nil {
			return fmt.Errorf("oidc: invalid private PEM for kid %s", rec.Kid)
		}
		raw, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return fmt.Errorf("oidc: parse private key %s: %w", rec.Kid, err)
		}
		privRaw, ok := raw.(*rsa.PrivateKey)
		if !ok {
			return fmt.Errorf("oidc: key %s is not RSA", rec.Kid)
		}
		priv, err := jwk.Import(privRaw)
		if err != nil {
			return fmt.Errorf("oidc: import private key %s: %w", rec.Kid, err)
		}
		_ = priv.Set(jwk.KeyIDKey, rec.Kid)
		_ = priv.Set(jwk.AlgorithmKey, jwa.RS256().String())
		pub, err := jwk.PublicKeyOf(priv)
		if err != nil {
			return fmt.Errorf("oidc: derive public key %s: %w", rec.Kid, err)
		}
		_ = pub.Set(jwk.KeyIDKey, rec.Kid)
		_ = pub.Set(jwk.AlgorithmKey, jwa.RS256().String())
		_ = pub.Set(jwk.KeyUsageKey, "sig")

		m.mu.Lock()
		m.private[rec.Kid] = priv
		m.rawPriv[rec.Kid] = privRaw
		m.rawPub[rec.Kid] = &privRaw.PublicKey
		// 避免重复 AddKey（多实例各自内存为空，正常不会重复）。
		if _, exists := m.public.LookupKeyID(rec.Kid); !exists {
			_ = m.public.AddKey(pub)
		}
		m.mu.Unlock()
		if rec.Status == "active" {
			active = rec.Kid
		}
	}
	if active == "" {
		return fmt.Errorf("oidc: no active key in imported records")
	}
	m.mu.Lock()
	m.current = active
	m.mu.Unlock()
	return nil
}

// ExportKey 导出指定 key 的 PEM（供持久化）。返回的是明文私钥，调用方负责加密存储。
func (m *KeyManager) ExportKey(kid string) (KeyRecord, error) {
	m.mu.RLock()
	raw, ok := m.rawPriv[kid]
	current := m.current
	m.mu.RUnlock()
	if !ok {
		return KeyRecord{}, fmt.Errorf("oidc: key %s not found", kid)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(raw)
	if err != nil {
		return KeyRecord{}, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&raw.PublicKey)
	if err != nil {
		return KeyRecord{}, err
	}
	status := "retired"
	if kid == current {
		status = "active"
	}
	return KeyRecord{
		Kid: kid, Status: status, Version: 1,
		PrivatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})),
		PublicPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})),
	}, nil
}

// HasActiveKey 报告密钥环是否已有当前签名密钥（启动时决定是否生成新 key）。
func (m *KeyManager) HasActiveKey() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.current != ""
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
	Purpose           string
	Audiences         []string
	ClientID          string
	Scope             string
	Issuer            string            `json:"iss"`
	Subject           string            `json:"sub"`
	Audience          string            `json:"aud"`
	Expires           int64             `json:"exp"`
	IssuedAt          int64             `json:"iat"`
	TenantID          string            `json:"tid,omitempty"`
	Roles             []string          `json:"roles,omitempty"`
	OrgID             string            `json:"org_id,omitempty"`
	PolicyVersion     int64             `json:"pv,omitempty"`
	CredentialVersion int64             `json:"cv,omitempty"`
	JTI               string            `json:"jti,omitempty"`    // token 唯一 ID，用于单点撤销
	SessionID         string            `json:"sid,omitempty"`    // 关联的 SSO Session，用于会话级撤销
	FamilyID          string            `json:"fid,omitempty"`    // 关联的 refresh family，用于链级撤销
	Nonce             string            `json:"nonce,omitempty"`  // OIDC authorization code 流程的 nonce 回传
	Custom            map[string]string `json:"custom,omitempty"` // 租户自定义声明（企业定制）
	// AMR 与 AuthTime 是原认证的真实事实（OIDC amr/auth_time）。
	// 资源端据此判断「这份凭据只证明了密码」，而不是按签发时间猜保证等级。
	AMR      []string `json:"amr,omitempty"`
	AuthTime int64    `json:"auth_time,omitempty"`
}

// Sign 签发 RS256 JWT，jwx 自动处理签名与 kid header。
// 保留旧签名给不关心请求生命周期的调用方；签发 HTTP 响应时必须使用
// SignWithContext，让门禁查询继承请求的 deadline 与取消信号。
func (m *KeyManager) Sign(claims TokenClaims, ttl time.Duration) (string, error) {
	return m.SignWithContext(context.Background(), claims, ttl)
}

// SignWithContext 使用调用方 context 完成门禁判定后再签发。
func (m *KeyManager) SignWithContext(ctx context.Context, claims TokenClaims, ttl time.Duration) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := m.gate.Check(ctx, credentialgate.OperationIssue, credentialgate.Facts{
		TenantID: claims.TenantID, UserID: claims.Subject, ClientID: claims.ClientID,
		SessionID: claims.SessionID, FamilyID: claims.FamilyID, JTI: claims.JTI,
		Scope: claims.Scope, Audience: claims.Audience, Grant: "authorization_code",
		CredentialVersion: claims.CredentialVersion, IssuedAt: claims.IssuedAt,
	}); err != nil {
		if errors.Is(err, credentialgate.ErrDenied) {
			return "", credentialgate.ErrDenied
		}
		return "", err
	}
	kid, key, err := m.CurrentKey()
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	if claims.Issuer == "" {
		claims.Issuer = m.IssuerForTenant(claims.TenantID)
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
	if claims.Audience == "" {
		claims.Audience = AdminAudience
	}
	// aud 必须是 []string，jwx 的 Audience() 读取的是列表类型
	values := map[string]any{
		"iss": claims.Issuer, "sub": claims.Subject,
		"aud": []string{claims.Audience},
		"exp": claims.Expires, "iat": claims.IssuedAt,
	}
	if len(claims.Audiences) > 0 {
		values["aud"] = claims.Audiences
	}
	if claims.ClientID != "" {
		values["client_id"] = claims.ClientID
	}
	if claims.Scope != "" {
		values["scope"] = claims.Scope
	}
	if claims.Purpose == "" {
		claims.Purpose = "access"
	}
	values["token_use"] = claims.Purpose
	if claims.TenantID != "" {
		values["tid"] = claims.TenantID
	}
	if claims.OrgID != "" {
		values["org_id"] = claims.OrgID
	}
	if claims.PolicyVersion > 0 {
		values["pv"] = claims.PolicyVersion
	}
	if claims.CredentialVersion > 0 {
		values["cv"] = claims.CredentialVersion
	}
	if len(claims.Roles) > 0 {
		values["roles"] = claims.Roles
	}
	if claims.Nonce != "" {
		values["nonce"] = claims.Nonce
	}
	values["jti"] = claims.JTI
	if claims.SessionID != "" {
		values["sid"] = claims.SessionID
	}
	if claims.FamilyID != "" {
		values["fid"] = claims.FamilyID
	}
	if len(claims.Custom) > 0 {
		values["custom"] = claims.Custom
	}
	if len(claims.AMR) > 0 {
		values["amr"] = claims.AMR
	}
	if claims.AuthTime > 0 {
		values["auth_time"] = claims.AuthTime
	}
	for k, v := range values {
		if err := tok.Set(k, v); err != nil {
			return "", err
		}
	}

	_ = kid // kid 已设置在 JWK 上，jwx 签名时自动带出
	headers := jws.NewHeaders()
	typ := "at+jwt"
	if claims.Purpose == "id" {
		typ = "JWT"
	}
	_ = headers.Set("typ", typ)
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256(), key, jws.WithProtectedHeaders(headers)))
	if err != nil {
		return "", err
	}
	return string(signed), nil
}

func (m *KeyManager) IssuerForTenant(tenant string) string {
	if tenant == "" {
		return m.issuer
	}
	return strings.TrimRight(m.issuer, "/") + "/t/" + url.PathEscape(tenant)
}

// Package oidc 实现 OIDC Provider 核心：RSA 密钥环、JWT 签发与 JWKS 输出。
// JWT/JWK 底层使用 lestrrat-go/jwx/v3（OIDC 认证库 zitadel/oidc、fosite 的同类依赖）。
//
// 密钥环按租户隔离（R-05）：discovery 的 issuer 是 per-tenant 的，若签名密钥
// 全局共用，资源端按 issuer 取 JWKS 后会跨租户接受 token。每个租户有独立的
// active key 与历史 key，JWKS 端点也按租户过滤。
package oidc

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

// tenantRing 是一个租户（含空串表示系统环）的独立密钥环。
type tenantRing struct {
	private map[string]jwk.Key         // kid → 私钥 JWK（签名用）
	rawPriv map[string]*rsa.PrivateKey // kid → 原始私钥（导出 PEM 用）
	rawPub  map[string]*rsa.PublicKey  // kid → 公钥（验签用）
	public  jwk.Set                    // 该租户的公钥集合（JWKS 输出）
	current string
}

func newTenantRing() *tenantRing {
	return &tenantRing{
		private: map[string]jwk.Key{},
		rawPriv: map[string]*rsa.PrivateKey{},
		rawPub:  map[string]*rsa.PublicKey{},
		public:  jwk.NewSet(),
	}
}

// KeyManager 管理各租户的签名密钥环，支持轮换（多 key 并存，按 kid 区分）。
// store 非空时，签发路径会对未知租户懒加载/创建密钥；为空时只能使用已导入的密钥。
type KeyManager struct {
	mu               sync.RWMutex
	rings            map[string]*tenantRing
	issuer           string
	resourceAudience string
	gate             credentialgate.Gate
	store            KeyStore
	ensureMu         sync.Mutex // 串行化懒创建，避免同租户并发生成多把 key
}

// NewKeyManager builds the keyring around one credential gate. The gate owns
// generation, client policy and revocation; there is no constructor that turns
// those checks off. Callers that need lazy per-tenant key provisioning use
// NewKeyManagerWithStore; without a store, keys must be imported or generated first.
func NewKeyManager(issuer string, gate credentialgate.Gate, audience ...string) *KeyManager {
	return NewKeyManagerWithStore(issuer, gate, nil, audience...)
}

// NewKeyManagerWithStore wires the persistence seam so a new tenant gets its own
// signing key on first issuance, without a service restart.
func NewKeyManagerWithStore(issuer string, gate credentialgate.Gate, store KeyStore, audience ...string) *KeyManager {
	if gate == nil {
		panic("oidc: credential gate required")
	}
	var resourceAudience string
	if len(audience) > 0 {
		resourceAudience = audience[0]
	}
	return &KeyManager{
		rings:            map[string]*tenantRing{},
		issuer:           issuer,
		gate:             gate,
		store:            store,
		resourceAudience: resourceAudience,
	}
}

func (m *KeyManager) Gate() credentialgate.Gate { return m.gate }

// ring 返回租户的密钥环；不存在时创建空环。
func (m *KeyManager) ring(tenantID string) *tenantRing {
	r, ok := m.rings[tenantID]
	if !ok {
		r = newTenantRing()
		m.rings[tenantID] = r
	}
	return r
}

// GenerateKey 为租户生成新密钥并设为当前签名密钥（保留旧密钥供历史 token 验签）。
func (m *KeyManager) GenerateKey(tenantID string) (kid string, err error) {
	raw, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", err
	}
	priv, err := jwk.Import(raw)
	if err != nil {
		return "", err
	}
	// kid 全局唯一（verify 按 kid 定位），时间戳加随机后缀避免并发/跨租户碰撞。
	suffix := make([]byte, 4)
	if _, err := rand.Read(suffix); err != nil {
		return "", err
	}
	kid = fmt.Sprintf("k_%d_%s", time.Now().UnixMilli(), hex.EncodeToString(suffix))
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
	if err := pub.Set(jwk.KeyIDKey, kid); err != nil {
		return "", err
	}
	if err := pub.Set(jwk.AlgorithmKey, jwa.RS256().String()); err != nil {
		return "", err
	}
	if err := pub.Set(jwk.KeyUsageKey, "sig"); err != nil {
		return "", err
	}

	m.mu.Lock()
	r := m.ring(tenantID)
	r.private[kid] = priv
	r.rawPriv[kid] = raw
	r.rawPub[kid] = &raw.PublicKey
	_ = r.public.AddKey(pub)
	r.current = kid
	m.mu.Unlock()
	return kid, nil
}

// KeyRecord 是持久化层的密钥记录（不依赖 GORM/DB，便于测试注入）。
// PrivatePEM / PublicPEM 分别为 PKCS#8 与 PKIX 的 PEM 文本；
// PrivatePEM 在落库前由调用方经 platform/secret 加密。
type KeyRecord struct {
	Kid        string
	TenantID   string
	PrivatePEM string
	PublicPEM  string
	Status     string // active / retired
	Version    int64
}

// ImportKeys 从持久化记录恢复各租户的密钥环，并把每租户 status=active 的 key
// 设为当前签名密钥。多实例启动时都调用它，即可共享 DB 中的 active keys。
func (m *KeyManager) ImportKeys(records []KeyRecord) error {
	if len(records) == 0 {
		return fmt.Errorf("oidc: no key records to import")
	}
	active := map[string]string{}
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
		r := m.ring(rec.TenantID)
		r.private[rec.Kid] = priv
		r.rawPriv[rec.Kid] = privRaw
		r.rawPub[rec.Kid] = &privRaw.PublicKey
		if _, exists := r.public.LookupKeyID(rec.Kid); !exists {
			_ = r.public.AddKey(pub)
		}
		m.mu.Unlock()
		if rec.Status == "active" {
			active[rec.TenantID] = rec.Kid
		}
	}
	if len(active) == 0 {
		return fmt.Errorf("oidc: no active key in imported records")
	}
	m.mu.Lock()
	for tenantID, kid := range active {
		m.ring(tenantID).current = kid
	}
	m.mu.Unlock()
	return nil
}

// ExportKey 导出指定租户 key 的 PEM（供持久化）。返回明文私钥，调用方负责加密存储。
func (m *KeyManager) ExportKey(tenantID, kid string) (KeyRecord, error) {
	m.mu.RLock()
	r, ok := m.rings[tenantID]
	if !ok {
		m.mu.RUnlock()
		return KeyRecord{}, fmt.Errorf("oidc: tenant %q has no keyring", tenantID)
	}
	raw, ok := r.rawPriv[kid]
	current := r.current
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
		Kid: kid, TenantID: tenantID, Status: status, Version: 1,
		PrivatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})),
		PublicPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})),
	}, nil
}

// HasActiveKey 报告租户密钥环是否已有当前签名密钥。
func (m *KeyManager) HasActiveKey(tenantID string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.rings[tenantID]
	return ok && r.current != ""
}

// CurrentKey 返回租户的当前签名密钥。
func (m *KeyManager) CurrentKey(tenantID string) (string, jwk.Key, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.rings[tenantID]
	if !ok || r.current == "" {
		return "", nil, fmt.Errorf("oidc: no signing key for tenant %q", tenantID)
	}
	return r.current, r.private[r.current], nil
}

// GetKey 按 kid 全局查找公钥（验签用；kid 全局唯一）。
func (m *KeyManager) GetKey(kid string) (*rsa.PublicKey, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, r := range m.rings {
		if raw, ok := r.rawPub[kid]; ok {
			return raw, true
		}
	}
	return nil, false
}

// JWKS 返回指定租户的标准 JSON Web Key Set（只含该租户的公钥）。
func (m *KeyManager) JWKS(tenantID string) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.rings[tenantID]
	if !ok || r.public.Len() == 0 {
		return nil, fmt.Errorf("oidc: no JWKS for tenant %q", tenantID)
	}
	return json.Marshal(r.public)
}

// EnsureTenantKey 保证租户已有 active key：内存中没有时先查库载入，
// 库里也没有则生成并持久化。签发/验签路径共用它，新租户无需重启即可签发。
func (m *KeyManager) EnsureTenantKey(ctx context.Context, tenantID string) error {
	if m.HasActiveKey(tenantID) {
		return nil
	}
	m.ensureMu.Lock()
	defer m.ensureMu.Unlock()
	if m.HasActiveKey(tenantID) {
		return nil
	}
	if m.store == nil {
		// 无持久化 seam 时是纯内存密钥环（测试替身）：仍按租户隔离，
		// 只是不跨实例共享。绝不回退到系统环，否则会重新打开跨租户验签。
		_, err := m.GenerateKey(tenantID)
		return err
	}
	records, err := m.store.LoadTenant(ctx, tenantID)
	if err != nil {
		return err
	}
	if len(records) > 0 {
		// 只导入该租户记录；ImportKeys 要求至少一条 active。
		for i := range records {
			records[i].TenantID = tenantID
		}
		return m.ImportKeys(records)
	}
	kid, err := m.GenerateKey(tenantID)
	if err != nil {
		return err
	}
	rec, err := m.ExportKey(tenantID, kid)
	if err != nil {
		return err
	}
	enc, err := encryptPrivate(rec.PrivatePEM)
	if err != nil {
		return fmt.Errorf("oidc: encrypt private key: %w", err)
	}
	if err := m.store.Save(ctx, rec, enc); err != nil {
		return fmt.Errorf("oidc: persist generated key %s (another instance may have won the active-key race; restart to reload the shared key): %w", kid, err)
	}
	return m.store.RetireOthers(ctx, tenantID, kid)
}

// TokenClaims 是签发的 ID/Access Token 中的标准 claims。
type TokenClaims struct {
	Purpose           string
	Audiences         []string
	ClientID          string
	Scope             string
	Issuer            string            `json:"iss"`
	Subject           string            `json:"sub"`
	ActorType         string            `json:"actor_type,omitempty"`
	CNFJKT            string            `json:"cnf_jkt,omitempty"`
	Audience          string            `json:"aud"`
	Expires           int64             `json:"exp"`
	IssuedAt          int64             `json:"iat"`
	TenantID          string            `json:"tid,omitempty"`
	Roles             []string          `json:"roles,omitempty"`
	OrgID             string            `json:"org_id,omitempty"`
	PolicyVersion     int64             `json:"pv,omitempty"`
	CredentialVersion int64             `json:"cv,omitempty"`
	JTI               string            `json:"jti,omitempty"`
	SessionID         string            `json:"sid,omitempty"`
	FamilyID          string            `json:"fid,omitempty"`
	Nonce             string            `json:"nonce,omitempty"`
	Custom            map[string]string `json:"custom,omitempty"`
	AMR               []string          `json:"amr,omitempty"`
	ACR               string            `json:"acr,omitempty"`
	AuthTime          int64             `json:"auth_time,omitempty"`
}

// Sign 签发 RS256 JWT（保留旧签名给不关心请求生命周期的调用方）。
func (m *KeyManager) Sign(claims TokenClaims, ttl time.Duration) (string, error) {
	return m.SignWithContext(context.Background(), claims, ttl)
}

// SignWithContext 使用调用方 context 完成门禁判定后，用该租户的当前密钥签发。
func (m *KeyManager) SignWithContext(ctx context.Context, claims TokenClaims, ttl time.Duration) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	grant := "authorization_code"
	actorType := claims.ActorType
	if actorType == credentialgate.ActorService {
		grant = "client_credentials"
	}
	if err := m.gate.Check(ctx, credentialgate.OperationIssue, credentialgate.Facts{
		TenantID: claims.TenantID, UserID: claims.Subject, ClientID: claims.ClientID,
		SessionID: claims.SessionID, FamilyID: claims.FamilyID, JTI: claims.JTI,
		Scope: claims.Scope, Audience: claims.Audience, Grant: grant,
		ActorType: actorType, CredentialVersion: claims.CredentialVersion, IssuedAt: claims.IssuedAt,
	}); err != nil {
		if errors.Is(err, credentialgate.ErrDenied) {
			return "", credentialgate.ErrDenied
		}
		return "", err
	}
	if err := m.EnsureTenantKey(ctx, claims.TenantID); err != nil {
		return "", err
	}
	kid, key, err := m.CurrentKey(claims.TenantID)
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
	if claims.ActorType != "" {
		values["actor_type"] = claims.ActorType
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
		// acr 只由本次真实方法推导，不接受 RP 在请求中声明的等级。
		for _, m := range claims.AMR {
			if m == "otp" || m == "webauthn" {
				claims.ACR = "urn:iam:acr:mfa"
				break
			}
		}
	}
	if claims.ACR != "" {
		values["acr"] = claims.ACR
	}
	if claims.CNFJKT != "" {
		values["cnf"] = map[string]string{"jkt": claims.CNFJKT}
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

// publicSetForTenant 构造只含指定租户指定 kid 的公钥集合。
// tid 来自未验签的 payload，仅用于选择公钥集合：篡改 tid 会导致 kid 在该租户
// 环中不存在而验签失败，不能构成本地验签绕过。
func (m *KeyManager) publicSetForTenant(tenantID, kid string) jwk.Set {
	m.mu.RLock()
	defer m.mu.RUnlock()
	set := jwk.NewSet()
	if r, ok := m.rings[tenantID]; ok {
		if k, found := r.public.LookupKeyID(kid); found {
			_ = set.AddKey(k)
		}
	}
	return set
}

// HasTenantKey 供验签路径判断某租户环是否已加载 kid。
func (m *KeyManager) HasTenantKey(tenantID, kid string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.rings[tenantID]
	if !ok {
		return false
	}
	_, found := r.rawPub[kid]
	return found
}

func (m *KeyManager) IssuerForTenant(tenant string) string {
	if tenant == "" {
		return m.issuer
	}
	return strings.TrimRight(m.issuer, "/") + "/t/" + url.PathEscape(tenant)
}

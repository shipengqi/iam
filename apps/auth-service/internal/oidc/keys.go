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
	// reloadedAt 记录「因未知 kid 回库重载」的时间，避免未认证 token 用随机
	// kid 把每次验签都变成一次 DB 查询。键由请求内容决定，所以有容量上限。
	reloadedAt map[string]time.Time
}

const (
	// reloadCooldown 是同一 (tenant, kid) 组合触发回库重载的最小间隔。
	// 新实例遇到另一副本刚生成的租户 key 时最多延迟这么久才认，属于可接受代价。
	reloadCooldown = 30 * time.Second
	// reloadCacheMax 限制重载记录的容量；超出时整体丢弃，保证内存有界。
	reloadCacheMax = 2048
)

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

// keyMaterial 是一把已生成但**尚未发布**到任何租户环的密钥材料。
// 它与租户解耦，正是为了让「先落库、后进内存」成为可能：落库失败的材料
// 可以被直接丢弃，绝不会被签发路径选中。
type keyMaterial struct {
	kid  string
	priv jwk.Key
	raw  *rsa.PrivateKey
	pub  jwk.Key
}

func newKeyMaterial() (*keyMaterial, error) {
	raw, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	priv, err := jwk.Import(raw)
	if err != nil {
		return nil, err
	}
	// kid 全局唯一（verify 按 kid 定位），时间戳加随机后缀避免并发/跨租户碰撞。
	suffix := make([]byte, 4)
	if _, err := rand.Read(suffix); err != nil {
		return nil, err
	}
	kid := fmt.Sprintf("k_%d_%s", time.Now().UnixMilli(), hex.EncodeToString(suffix))
	if err := priv.Set(jwk.KeyIDKey, kid); err != nil {
		return nil, err
	}
	if err := priv.Set(jwk.AlgorithmKey, jwa.RS256().String()); err != nil {
		return nil, err
	}
	pub, err := jwk.PublicKeyOf(priv)
	if err != nil {
		return nil, err
	}
	if err := pub.Set(jwk.KeyIDKey, kid); err != nil {
		return nil, err
	}
	if err := pub.Set(jwk.AlgorithmKey, jwa.RS256().String()); err != nil {
		return nil, err
	}
	if err := pub.Set(jwk.KeyUsageKey, "sig"); err != nil {
		return nil, err
	}
	return &keyMaterial{kid: kid, priv: priv, raw: raw, pub: pub}, nil
}

// publish 把材料挂进租户环并设为当前签名密钥（保留旧密钥供历史 token 验签）。
// 调用方必须持有 m.mu 写锁。
func (m *KeyManager) publish(tenantID string, mat *keyMaterial) {
	r := m.ring(tenantID)
	r.private[mat.kid] = mat.priv
	r.rawPriv[mat.kid] = mat.raw
	r.rawPub[mat.kid] = &mat.raw.PublicKey
	_ = r.public.AddKey(mat.pub)
	r.current = mat.kid
}

// GenerateKey 为租户生成新密钥并设为当前签名密钥（保留旧密钥供历史 token 验签）。
// 它只改内存：需要跨实例共享的调用方必须走 EnsureTenantKey。
func (m *KeyManager) GenerateKey(tenantID string) (string, error) {
	mat, err := newKeyMaterial()
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	m.publish(tenantID, mat)
	m.mu.Unlock()
	return mat.kid, nil
}

// KeyRecord 是持久化层的密钥记录（不依赖 GORM/DB，便于测试注入）。
// PrivatePEM / PublicPEM 分别为 PKCS#8 与 PKIX 的 PEM 文本；
// PrivatePEM 在落库前由调用方经 platform/secret 加密。
type KeyRecord struct {
	Kid        string
	TenantID   string
	PrivatePEM string
	PublicPEM  string
	Status     string // active / retired / revoked
	Version    int64
	CreatedAt  time.Time
	UpdatedAt  time.Time
}

// ImportKeys 从持久化记录恢复各租户的密钥环，并把每租户 status=active 的 key
// 设为当前签名密钥。多实例启动时都调用它，即可共享 DB 中的 active keys。
func (m *KeyManager) ImportKeys(records []KeyRecord) error {
	return m.importRecords(records, true)
}

// importRecords 把持久化记录装入内存环。requireActive 为 true 时（启动/签发路径）
// 要求至少有一条 active，否则无法签名；为 false 时（验签/JWKS 重载）只要求能验签
// 历史 token，允许该租户的 key 已全部 retired。
func (m *KeyManager) importRecords(records []KeyRecord, requireActive bool) error {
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
	if requireActive && len(active) == 0 {
		return fmt.Errorf("oidc: no active key in imported records")
	}
	m.mu.Lock()
	for tenantID, kid := range active {
		m.ring(tenantID).current = kid
	}
	m.mu.Unlock()
	return nil
}

// loadTenant 从持久化层把某租户的全部密钥装入内存环，报告是否载入了记录。
// 它**只读不写**：验签与 JWKS 缺 key 时借它跟上其他副本，绝不能借它造 key，
// 否则公开端点就能让任意租户 ID 触发密钥生成。
func (m *KeyManager) loadTenant(ctx context.Context, tenantID string) (bool, error) {
	if m.store == nil {
		return false, nil
	}
	records, err := m.store.LoadTenant(ctx, tenantID)
	if err != nil {
		return false, err
	}
	if len(records) == 0 {
		return false, nil
	}
	for i := range records {
		records[i].TenantID = tenantID
	}
	if err := m.importRecords(records, false); err != nil {
		return false, err
	}
	return true, nil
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
	status := "retired"
	if kid == current {
		status = "active"
	}
	return keyRecordFromRaw(tenantID, kid, raw, status, 1)
}

// keyRecordFromRaw 把原始私钥导出为可持久化的记录（PEM 明文，加密由调用方完成）。
func keyRecordFromRaw(tenantID, kid string, raw *rsa.PrivateKey, status string, version int64) (KeyRecord, error) {
	privDER, err := x509.MarshalPKCS8PrivateKey(raw)
	if err != nil {
		return KeyRecord{}, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&raw.PublicKey)
	if err != nil {
		return KeyRecord{}, err
	}
	return KeyRecord{
		Kid: kid, TenantID: tenantID, Status: status, Version: version,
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
	return m.JWKSWithContext(context.Background(), tenantID)
}

// JWKSWithContext 在内存环里没有该租户公钥时回库重载一次：多副本部署下，
// 新租户的 key 是另一台实例生成的，本实例的 JWKS 必须能跟上，否则资源端
// 拿到 issuer 却取不到公钥。重载仍为空则报错——JWKS 不能凭空造 key。
func (m *KeyManager) JWKSWithContext(ctx context.Context, tenantID string) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if data, err := m.jwks(tenantID); err == nil {
		return data, nil
	}
	if _, err := m.loadTenant(ctx, tenantID); err != nil {
		return nil, err
	}
	return m.jwks(tenantID)
}

func (m *KeyManager) jwks(tenantID string) ([]byte, error) {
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
//
// 顺序固定为「生成材料 → 落库 → 发布到内存环」。若先发布再落库，Save 失败
// （多副本竞争唯一索引、DB 故障）时这把只存在于本进程的 key 会继续被签发，
// 其他副本既验不过也取不到它，形成签名密钥裂脑；现在失败的材料从未进环，
// 竞争失败的一方回库重载胜出者的 key 继续工作。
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
	loaded, err := m.loadTenant(ctx, tenantID)
	if err != nil {
		return err
	}
	if loaded && m.HasActiveKey(tenantID) {
		return nil
	}
	// 库里只有 retired key 时仍需生成新的 active，不能无签名密钥启动签发。
	mat, err := newKeyMaterial()
	if err != nil {
		return err
	}
	rec, err := keyRecordFromRaw(tenantID, mat.kid, mat.raw, "active", 1)
	if err != nil {
		return err
	}
	enc, err := encryptPrivate(rec.PrivatePEM)
	if err != nil {
		return fmt.Errorf("oidc: encrypt private key: %w", err)
	}
	if err := m.store.Save(ctx, rec, enc); err != nil {
		// 竞争失败的一方通常是另一个副本已经写入 active key：重载共享它即可，
		// 不必让实例重启。重载也拿不到 active 时 fail-fast，且本进程没有
		// 留下任何未持久化的签名密钥。
		if ok, loadErr := m.loadTenant(ctx, tenantID); loadErr == nil && ok && m.HasActiveKey(tenantID) {
			return nil
		}
		return fmt.Errorf("oidc: persist generated key %s (another instance may have won the active-key race; restart to reload the shared key): %w", mat.kid, err)
	}
	m.mu.Lock()
	m.publish(tenantID, mat)
	m.mu.Unlock()
	return m.store.RetireOthers(ctx, tenantID, mat.kid)
}

// RotateKey 主动轮换租户的签名密钥：先持久化新 active 并把旧 active 标为 retired
// （保留旧公钥在 JWKS 中供宽限期内历史 token 验签），再发布到本进程内存环。
func (m *KeyManager) RotateKey(ctx context.Context, tenantID string) (string, error) {
	m.ensureMu.Lock()
	defer m.ensureMu.Unlock()
	mat, err := newKeyMaterial()
	if err != nil {
		return "", err
	}
	if m.store != nil {
		version := int64(1)
		if existing, loadErr := m.store.LoadTenant(ctx, tenantID); loadErr == nil {
			for _, rec := range existing {
				if rec.Version >= version {
					version = rec.Version + 1
				}
			}
		}
		rec, err := keyRecordFromRaw(tenantID, mat.kid, mat.raw, "active", version)
		if err != nil {
			return "", err
		}
		enc, err := encryptPrivate(rec.PrivatePEM)
		if err != nil {
			return "", fmt.Errorf("oidc: encrypt rotated private key: %w", err)
		}
		if lc, ok := m.store.(KeyLifecycleStore); ok {
			if err := lc.Rotate(ctx, tenantID, rec, enc); err != nil {
				return "", err
			}
		} else {
			if err := m.store.RetireOthers(ctx, tenantID, mat.kid); err != nil {
				return "", err
			}
			if err := m.store.Save(ctx, rec, enc); err != nil {
				return "", err
			}
		}
	}
	m.mu.Lock()
	m.publish(tenantID, mat)
	m.mu.Unlock()
	return mat.kid, nil
}

// RevokeKey 应急吊销指定 kid（密钥泄漏等场景）：立即从内存环与持久化层剔除，
// 不再用于签发也不再出现在 JWKS 中；若被吊销的是当前签名密钥，自动轮换出新 active key。
func (m *KeyManager) RevokeKey(ctx context.Context, tenantID, kid string) error {
	if kid == "" {
		return fmt.Errorf("oidc: kid is required")
	}
	if m.store != nil {
		if lc, ok := m.store.(KeyLifecycleStore); ok {
			if err := lc.Revoke(ctx, tenantID, kid); err != nil {
				return err
			}
		}
	}
	wasCurrent := false
	m.mu.Lock()
	if r, ok := m.rings[tenantID]; ok {
		delete(r.private, kid)
		delete(r.rawPriv, kid)
		delete(r.rawPub, kid)
		if pub, found := r.public.LookupKeyID(kid); found {
			_ = r.public.RemoveKey(pub)
		}
		if r.current == kid {
			r.current = ""
			wasCurrent = true
		}
	}
	m.mu.Unlock()
	if wasCurrent {
		_, err := m.RotateKey(ctx, tenantID)
		return err
	}
	return nil
}

// PruneExpiredKeys 清理宽限期已过的 retired 旧钥，并同步刷新内存环公钥集。
func (m *KeyManager) PruneExpiredKeys(ctx context.Context, tenantID string, grace time.Duration) (int, error) {
	if grace < 0 {
		grace = 0
	}
	cutoff := time.Now().UTC().Add(-grace)
	if m.store == nil {
		return 0, nil
	}
	lc, ok := m.store.(KeyLifecycleStore)
	if !ok {
		return 0, nil
	}
	deleted, err := lc.DeleteRetiredBefore(ctx, tenantID, cutoff)
	if err != nil {
		return 0, err
	}
	if deleted > 0 {
		// 重建内存环公钥集合，使被清理的 retired 公钥立即从 JWKS 消失。
		records, loadErr := m.store.LoadTenant(ctx, tenantID)
		if loadErr != nil {
			return int(deleted), loadErr
		}
		m.mu.Lock()
		delete(m.rings, tenantID)
		m.mu.Unlock()
		if len(records) > 0 {
			if impErr := m.importRecords(records, false); impErr != nil {
				return int(deleted), impErr
			}
		}
	}
	return int(deleted), nil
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
	AMR          []string `json:"amr,omitempty"`
	UserVerified bool     `json:"-"`
	ACR          string   `json:"acr,omitempty"`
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
		// acr 只由本次真实方法与 UV 事实推导，与 authn.Evaluate 同源，不接受 RP 声明：
		// 仅 UP 的独立 WebAuthn 断言是单因子，不得签发 urn:iam:acr:mfa。
		if isMultiFactorAMR(claims.AMR, claims.UserVerified) {
			claims.ACR = "urn:iam:acr:mfa"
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

func isMultiFactorAMR(amr []string, userVerified bool) bool {
	hasPwd := contains(amr, "pwd")
	hasOTP := contains(amr, "otp")
	hasWebAuthn := contains(amr, "webauthn")
	if hasPwd && (hasOTP || hasWebAuthn) {
		return true
	}
	return hasWebAuthn && userVerified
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

// reloadForUnknownKid 在验签遇到内存里没有的 kid 时回库重载该租户。
// 另一副本懒创建的新租户 key 只有回库才看得见；但 kid 与 tid 都来自未认证
// token，所以同一 (tenant, kid) 组合在 reloadCooldown 内只查一次库，
// 避免随机 kid 把验签放大成 DB 压力。
func (m *KeyManager) reloadForUnknownKid(ctx context.Context, tenantID, kid string) error {
	if m.store == nil {
		return nil
	}
	cacheKey := tenantID + "\x00" + kid
	now := time.Now()
	m.mu.Lock()
	if m.reloadedAt == nil {
		m.reloadedAt = map[string]time.Time{}
	}
	if at, ok := m.reloadedAt[cacheKey]; ok && now.Sub(at) < reloadCooldown {
		m.mu.Unlock()
		return nil
	}
	if len(m.reloadedAt) >= reloadCacheMax {
		// 键由请求方决定，必须有界：满了整体丢弃，代价只是多查一次库。
		m.reloadedAt = map[string]time.Time{}
	}
	m.reloadedAt[cacheKey] = now
	m.mu.Unlock()

	_, err := m.loadTenant(ctx, tenantID)
	return err
}

func (m *KeyManager) IssuerForTenant(tenant string) string {
	if tenant == "" {
		return m.issuer
	}
	return strings.TrimRight(m.issuer, "/") + "/t/" + url.PathEscape(tenant)
}

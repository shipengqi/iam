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
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"sort"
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
	// version 是最近一次与持久化层对齐的租户密钥环权威版本。
	// store 非空时，签发/验签/JWKS 前都要与权威版本比较；不一致即整体重载。
	version string
}

// staleKeyRingVersion 是不可能是合法版本摘要的哨兵值：本实例写入持久化层后
// 把环标为 stale，下一次读取路径强制回库重载，避免依赖消息或 TTL 才收敛。
const staleKeyRingVersion = "\x00stale"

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
	reloadMu         sync.Mutex // 串行化租户环重载，避免旧快照覆盖新快照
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
//
// 导入按租户整体替换内存环而不是追加：持久化记录是权威快照，已撤销/清理的
// 密钥不能因为曾经加载过而留在环里继续参与验签或 JWKS 输出。
func (m *KeyManager) ImportKeys(records []KeyRecord) error {
	if len(records) == 0 {
		return fmt.Errorf("oidc: no key records to import")
	}
	rings := map[string]*tenantRing{}
	active := map[string]string{}
	for _, rec := range records {
		r, ok := rings[rec.TenantID]
		if !ok {
			r = newTenantRing()
			rings[rec.TenantID] = r
		}
		if err := addRecordToRing(r, rec); err != nil {
			return err
		}
		if rec.Status == "active" {
			active[rec.TenantID] = rec.Kid
		}
	}
	if len(active) == 0 {
		return fmt.Errorf("oidc: no active key in imported records")
	}
	for tenantID, kid := range active {
		rings[tenantID].current = kid
	}
	m.mu.Lock()
	for tenantID, r := range rings {
		m.rings[tenantID] = r
	}
	m.mu.Unlock()
	return nil
}

// addRecordToRing 把一条持久化记录解析进租户环；revoked 记录不进入验签环。
func addRecordToRing(r *tenantRing, rec KeyRecord) error {
	if rec.Status == "revoked" {
		return nil
	}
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

	r.private[rec.Kid] = priv
	r.rawPriv[rec.Kid] = privRaw
	r.rawPub[rec.Kid] = &privRaw.PublicKey
	if _, exists := r.public.LookupKeyID(rec.Kid); !exists {
		_ = r.public.AddKey(pub)
	}
	return nil
}

// buildTenantRing 从持久化记录构建全新的租户环（不修改现有环）。
func buildTenantRing(records []KeyRecord) (*tenantRing, error) {
	r := newTenantRing()
	active := ""
	for _, rec := range records {
		if err := addRecordToRing(r, rec); err != nil {
			return nil, err
		}
		if rec.Status == "active" {
			active = rec.Kid
		}
	}
	r.current = active
	return r, nil
}

// keyRingFingerprint 为不支持 KeyVersionStore 的存储计算确定性版本摘要。
// 摘要包含 revoked 记录与状态变化，因此吊销/清理也会改变版本。
func keyRingFingerprint(records []KeyRecord) string {
	if len(records) == 0 {
		return ""
	}
	sorted := make([]KeyRecord, len(records))
	copy(sorted, records)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Kid == sorted[j].Kid {
			return sorted[i].TenantID < sorted[j].TenantID
		}
		return sorted[i].Kid < sorted[j].Kid
	})
	h := sha256.New()
	for _, rec := range sorted {
		fmt.Fprintf(h, "%s\x00%s\x00%d\n", rec.Kid, rec.Status, rec.Version)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (m *KeyManager) localRingVersion(tenantID string) (string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.rings[tenantID]
	if !ok {
		return "", false
	}
	return r.version, true
}

func (m *KeyManager) replaceTenantRing(tenantID string, r *tenantRing, version string) {
	r.version = version
	m.mu.Lock()
	m.rings[tenantID] = r
	m.mu.Unlock()
}

// markTenantStale 使本实例刚写入持久化层的变更在下一次读取路径强制回库对齐。
func (m *KeyManager) markTenantStale(tenantID string) {
	m.mu.Lock()
	if r, ok := m.rings[tenantID]; ok {
		r.version = staleKeyRingVersion
	}
	m.mu.Unlock()
}

// tenantFresh 核对内存环是否与持久化层的权威版本一致。
// 读取版本失败必须返回错误：不能以无法确认的旧密钥继续签发/验签。
func (m *KeyManager) tenantFresh(ctx context.Context, tenantID string) (bool, error) {
	if m.store == nil {
		return true, nil
	}
	if vs, ok := m.store.(KeyVersionStore); ok {
		ver, err := vs.LoadTenantVersion(ctx, tenantID)
		if err != nil {
			return false, fmt.Errorf("oidc: load keyring version for tenant %q: %w", tenantID, err)
		}
		local, exists := m.localRingVersion(tenantID)
		if !exists {
			return ver == "", nil
		}
		return local == ver, nil
	}
	records, err := m.store.LoadTenant(ctx, tenantID)
	if err != nil {
		return false, fmt.Errorf("oidc: load tenant keys for %q: %w", tenantID, err)
	}
	ver := keyRingFingerprint(records)
	local, exists := m.localRingVersion(tenantID)
	if !exists {
		return ver == "", nil
	}
	return local == ver, nil
}

// ensureFresh 是签发/验签/JWKS 前的权威复核点：版本变化时整体替换租户环，
// 版本或加载失败时返回错误（fail-closed），不依赖 MQ 消息是否送达。
func (m *KeyManager) ensureFresh(ctx context.Context, tenantID string) error {
	if m.store == nil {
		return nil
	}
	fresh, err := m.tenantFresh(ctx, tenantID)
	if err != nil {
		return err
	}
	if fresh {
		return nil
	}
	m.reloadMu.Lock()
	defer m.reloadMu.Unlock()
	fresh, err = m.tenantFresh(ctx, tenantID)
	if err != nil {
		return err
	}
	if fresh {
		return nil
	}
	_, err = m.reloadTenantLocked(ctx, tenantID)
	return err
}

// reloadTenantLocked 从持久化层读取一致的租户密钥快照并整体替换内存环。
// 调用方必须持有 m.reloadMu。
func (m *KeyManager) reloadTenantLocked(ctx context.Context, tenantID string) (bool, error) {
	if m.store == nil {
		return false, nil
	}
	if vs, ok := m.store.(KeyVersionStore); ok {
		const maxAttempts = 3
		for attempt := 0; attempt < maxAttempts; attempt++ {
			before, err := vs.LoadTenantVersion(ctx, tenantID)
			if err != nil {
				return false, fmt.Errorf("oidc: load keyring version for tenant %q: %w", tenantID, err)
			}
			records, err := m.store.LoadTenant(ctx, tenantID)
			if err != nil {
				return false, err
			}
			after, err := vs.LoadTenantVersion(ctx, tenantID)
			if err != nil {
				return false, fmt.Errorf("oidc: load keyring version for tenant %q: %w", tenantID, err)
			}
			if before != after {
				continue
			}
			ring, err := buildTenantRing(records)
			if err != nil {
				return false, err
			}
			m.replaceTenantRing(tenantID, ring, before)
			return len(records) > 0, nil
		}
		return false, fmt.Errorf("oidc: keyring for tenant %q changed while reloading", tenantID)
	}
	records, err := m.store.LoadTenant(ctx, tenantID)
	if err != nil {
		return false, err
	}
	ring, err := buildTenantRing(records)
	if err != nil {
		return false, err
	}
	m.replaceTenantRing(tenantID, ring, keyRingFingerprint(records))
	return len(records) > 0, nil
}

// loadTenant 从持久化层把某租户的全部密钥装入内存环，报告是否载入了记录。
// 它**只读不写**：验签与 JWKS 缺 key 时借它跟上其他副本，绝不能借它造 key，
// 否则公开端点就能让任意租户 ID 触发密钥生成。
func (m *KeyManager) loadTenant(ctx context.Context, tenantID string) (bool, error) {
	if m.store == nil {
		return false, nil
	}
	m.reloadMu.Lock()
	defer m.reloadMu.Unlock()
	return m.reloadTenantLocked(ctx, tenantID)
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
	// 每次输出前复核权威版本：其他副本的轮换、吊销与清理必须在 JWKS 中收敛；
	// 无法确认权威状态时 fail-closed，不能继续输出可能已吊销的公钥。
	if err := m.ensureFresh(ctx, tenantID); err != nil {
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
	// 本地已有 active key 时先与权威版本对齐：其他副本可能已轮换/吊销它。
	// 本地没有 active key 时下面的 loadTenant 本身就会读取权威快照。
	if m.HasActiveKey(tenantID) {
		if err := m.ensureFresh(ctx, tenantID); err != nil {
			return err
		}
		if m.HasActiveKey(tenantID) {
			return nil
		}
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
	m.markTenantStale(tenantID)
	return m.store.RetireOthers(ctx, tenantID, mat.kid)
}

// RotateKey 主动轮换租户的签名密钥：先持久化新 active 并把旧 active 标为 retired
// （保留旧公钥在 JWKS 中供宽限期内历史 token 验签），再发布到本进程内存环。
func (m *KeyManager) RotateKey(ctx context.Context, tenantID string) (string, error) {
	if err := m.ensureFresh(ctx, tenantID); err != nil {
		return "", err
	}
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
	if m.store != nil {
		m.markTenantStale(tenantID)
	}
	return mat.kid, nil
}

// RevokeKey 应急吊销指定 kid（密钥泄漏等场景）：立即从内存环与持久化层剔除，
// 不再用于签发也不再出现在 JWKS 中；若被吊销的是当前签名密钥，自动轮换出新 active key。
func (m *KeyManager) RevokeKey(ctx context.Context, tenantID, kid string) error {
	if kid == "" {
		return fmt.Errorf("oidc: kid is required")
	}
	if m.store != nil {
		if err := m.ensureFresh(ctx, tenantID); err != nil {
			return err
		}
		if lc, ok := m.store.(KeyLifecycleStore); ok {
			if err := lc.Revoke(ctx, tenantID, kid); err != nil {
				return err
			}
		} else {
			records, err := m.store.LoadTenant(ctx, tenantID)
			if err != nil {
				return err
			}
			for _, rec := range records {
				if rec.Kid != kid {
					continue
				}
				rec.Status = "revoked"
				enc, encErr := encryptPrivate(rec.PrivatePEM)
				if encErr != nil {
					return encErr
				}
				if err := m.store.Save(ctx, rec, enc); err != nil {
					return err
				}
				break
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
	if m.store != nil {
		m.markTenantStale(tenantID)
	}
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
		// 整体重载并替换内存环，使被清理的 retired 公钥立即从 JWKS 与验签中消失。
		if _, loadErr := m.loadTenant(ctx, tenantID); loadErr != nil {
			m.markTenantStale(tenantID)
			return int(deleted), loadErr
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
	AMR               []string          `json:"amr,omitempty"`
	UserVerified      bool              `json:"-"`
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

// refreshKeyForVerify 在验签前确认公钥可用：本地已知 kid 先复核权威版本
// （吊销/清理会被整体重载剔除），未知 kid 走带冷却的回库重载。
func (m *KeyManager) refreshKeyForVerify(ctx context.Context, tenantID, kid string) error {
	if m.HasTenantKey(tenantID, kid) {
		return m.ensureFresh(ctx, tenantID)
	}
	return m.reloadForUnknownKid(ctx, tenantID, kid)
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

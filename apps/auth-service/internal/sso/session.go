// Package sso 实现中央 SSO Session：Redis 存储、静默认证（prompt=none）、单点登出。
package sso

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/redis/go-redis/v9"
)

var (
	ErrNoSession = errors.New("sso: no session")
	ErrDisabled  = errors.New("sso: disabled for this tenant")
)

// Session 是 SSO 会话内容。
//
// 它保存的是「原认证的真实事实」而不是「当前策略是否满足」：方法、认证时间、
// 本次是否完成 UV 与凭据代际。每次静默授权/复用时按当前策略重新判定（ADR-0008），
// 因此策略升级后旧的密码会话不会自动变成 MFA 会话。
//
// Methods/AuthTime 为空表示无法证明保证（本批次之前建立的旧会话）：
// 保守按「只有未知单因子」处理，绝不补填当前用户的因子状态。
//
// 一个会话有两个标识，不能互相代替：
//   - Handle 是公开不透明句柄：设备列表、审计、token 的 sid claim、撤销范围都用它，
//     拿到它无法换取会话；
//   - ID 是 iam_sso Cookie 的明文口令：只出现在 Create 返回值与请求解析的瞬间，
//     不落 Redis（Redis 只保存 TokenDigest）、不进 claims、不进任何列表。
type Session struct {
	// Handle 是会话的公开标识，允许离开 HttpOnly Cookie 边界。
	Handle string `json:"handle"`

	// ID 是会话口令（Cookie 值），绝不持久化、绝不出现在响应里。
	ID string `json:"-"`

	// TokenDigest 是 ID 的摘要，Redis 以它为会话键并按 Cookie 反查。
	TokenDigest string `json:"token_digest,omitempty"`

	TenantID          string `json:"tenant_id"`
	UserID            string `json:"user_id"`
	CredentialVersion int64
	Methods           []string  `json:"methods,omitempty"`
	AuthTime          time.Time `json:"auth_time,omitempty"`
	UserVerified      bool      `json:"uv,omitempty"`
	CreatedAt         time.Time
	ExpiresAt         time.Time

	// 设备展示字段：仅用于「这是哪台设备」的可读描述，绝不参与授权判定。
	// IP/UA 来自建立会话时的请求，不信任客户端自带值；缺字段的旧会话留空。
	IP        string `json:"ip,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`

	// 会话策略事实（B5 / R-16）：在签发时固化进会话，之后按会话自身的值判定，
	// 不因租户策略改动而追溯改变既有会话。零值兼容旧会话：
	// MaxSessions<=0 表示不受并发上限约束；两个 timeout<=0 表示不启用额外超时。
	LastActiveAt    time.Time     `json:"last_active_at,omitempty"`
	MaxSessions     int           `json:"max_sessions,omitempty"`
	IdleTimeout     time.Duration `json:"idle_timeout,omitempty"`
	AbsoluteTimeout time.Duration `json:"absolute_timeout,omitempty"`

	// Federation 记录建立该会话的外部身份来源，用于 IdP 发起单点登出时按
	// 已验证的 NameID / SessionIndex 精确匹配本地会话；本地密码会话为空。
	Federation *FederationBinding `json:"federation,omitempty"`
}

// FederationBinding 是会话与外部身份来源的绑定事实（不含凭据）。
// ProviderKey 是租户内 IdP 配置键，SourceNamespace 由配置推导，Subject 是
// IdP 已验证的稳定 NameID，SessionIndex 是该次 SAML 认证的会话索引（可选）。
type FederationBinding struct {
	ProviderKey     string `json:"provider_key"`
	ProviderType    string `json:"provider_type,omitempty"`
	SourceNamespace string `json:"source_namespace"`
	Subject         string `json:"subject"`
	SessionIndex    string `json:"session_index,omitempty"`
}

type federationBindingContextKey struct{}

// WithFederationBinding 把外部身份来源放进签发上下文，供 Store.Create 固化进会话。
func WithFederationBinding(ctx context.Context, binding FederationBinding) context.Context {
	return context.WithValue(ctx, federationBindingContextKey{}, binding)
}

func federationBindingFromContext(ctx context.Context) *FederationBinding {
	if b, ok := ctx.Value(federationBindingContextKey{}).(FederationBinding); ok {
		return &b
	}
	return nil
}

// Policy 是签发时固化的会话策略。零值表示「沿用旧行为」，
// 供未走 sessionissue 的测试与兼容路径使用；生产签发必须显式传入。
type Policy struct {
	MaxSessions     int
	IdleTimeout     time.Duration
	AbsoluteTimeout time.Duration
}

type policyContextKey struct{}

// WithPolicy 把签发策略放进 context，供 Store.Create 固化进会话。
// 与 WithDevice 同模式：不改 Store 接口签名，既有调用点零改动。
func WithPolicy(ctx context.Context, p Policy) context.Context {
	return context.WithValue(ctx, policyContextKey{}, p)
}

func policyFromContext(ctx context.Context) Policy {
	if p, ok := ctx.Value(policyContextKey{}).(Policy); ok {
		return p
	}
	return Policy{}
}

// expiredByPolicy 判定会话是否因闲置/绝对超时失效。零值超时不启用。
// 只按会话固化的事实判定，不读取当前租户策略——策略升级不追溯既有会话。
func (s *Session) expiredByPolicy(now time.Time) bool {
	if !s.ExpiresAt.IsZero() && !now.Before(s.ExpiresAt) {
		return true
	}
	if s.AbsoluteTimeout > 0 && !s.CreatedAt.IsZero() && !now.Before(s.CreatedAt.Add(s.AbsoluteTimeout)) {
		return true
	}
	base := s.LastActiveAt
	if base.IsZero() {
		base = s.CreatedAt
	}
	if s.IdleTimeout > 0 && !base.IsZero() && !now.Before(base.Add(s.IdleTimeout)) {
		return true
	}
	return false
}

type deviceContextKey struct{}

// Device 是建立会话时的请求设备事实（IP/User-Agent）。
// 通过 context 注入而非改 Create 签名：既有调用点无需传参，测试可显式构造。
type Device struct {
	IP        string
	UserAgent string
}

// WithDevice 把设备事实放进 context，供 sso.Store.Create 读取。
func WithDevice(ctx context.Context, d Device) context.Context {
	return context.WithValue(ctx, deviceContextKey{}, d)
}

func deviceFromContext(ctx context.Context) Device {
	if d, ok := ctx.Value(deviceContextKey{}).(Device); ok {
		return d
	}
	return Device{}
}

// DeviceFromContext 供认证链路读取请求设备事实（IP/User-Agent）。
// 唯一写入者仍是 handler 的 withRequestDevice，不接受请求体自报。
func DeviceFromContext(ctx context.Context) Device { return deviceFromContext(ctx) }

// AuthContext 把会话中的真实认证事实转成判定上下文。
func (s *Session) AuthContext() authn.Context {
	return authn.Context{
		TenantID: s.TenantID, UserID: s.UserID,
		AuthTime: s.AuthTime, Methods: append([]string(nil), s.Methods...),
		UserVerified: s.UserVerified, CredentialVersion: s.CredentialVersion,
	}
}

// Store 抽象登录会话（Login Session）存储。该 interface 是测试面：
// contracttest.RunStoreContract 对任意 adapter 跑同一组共享契约用例。
//
// 统一语义：
//   - Get/GetByHandle 在租户错配、会话不存在或已过期时返回 ErrNoSession；
//   - Get/Touch/Delete 的第二个标识是会话口令（Cookie 值），只有持有它的
//     调用方才能用；GetByHandle/DeleteByHandle 的第二个标识是公开句柄；
//   - ListByUser 返回的会话只有公开句柄，ID 恒为空——列表永远不携带口令；
//   - Touch 只滑动已存在且未过期的会话有效期，缺失/过期一律 ErrNoSession；
//   - Create 在 MaxSessions>0 时先淘汰既有会话里超出上限的部分再写入，刚签发的
//     会话永不参与淘汰；牺牲者按到期时刻升序挑选（TTL 相同的会话即创建顺序），
//     因此「新会话 TTL 更短」不会让本次登录拿到一个当场失效的 Cookie；
//   - Delete/DeleteByHandle/DeleteUserSessions 幂等，且严格限定 tenantID（+ userID）范围。
//
// 能力边界（不进入跨 adapter 断言）：
//   - Redis 维护独立的用户索引（ZSET，member=句柄、score=到期时刻毫秒），其 TTL
//     覆盖该用户全部存活会话（至少为最长存活会话到期后 1h），Create/Touch 只延长
//     不缩短；读写路径用 ZREMRANGEBYSCORE 裁掉过期成员，索引规模与「仍存活的会话」
//     同尺度，保证会话存续期间批量撤销能枚举到它；
//   - MemoryStore 无独立索引 TTL，过期由 Get/Touch 按 ExpiresAt 判定，
//     byUser 索引在 Delete/DeleteUserSessions 时清理。
//     两者都保证：会话存活期内（含 Touch 后）批量撤销覆盖全部会话。
type Store interface {
	Create(ctx context.Context, tenantID, userID string, ttl time.Duration) (*Session, error)
	Get(ctx context.Context, tenantID, sessionToken string) (*Session, error)
	// GetByHandle 按公开句柄读取会话，供设备列表与按句柄撤销使用。
	// 返回的会话不含明文口令（Session.ID 为空）。
	GetByHandle(ctx context.Context, tenantID, handle string) (*Session, error)
	Touch(ctx context.Context, tenantID, sessionToken string, ttl time.Duration) error
	Delete(ctx context.Context, tenantID, sessionToken string) error
	// DeleteByHandle 按公开句柄删除会话，语义与 Delete 一致（幂等、限租户）。
	DeleteByHandle(ctx context.Context, tenantID, handle string) error
	// DeleteUserSessions 删除用户在租户下的所有会话（单点登出/改密/停用）。
	DeleteUserSessions(ctx context.Context, tenantID, userID string) error
	// ListByUser 列出用户在租户下仍未过期的会话，按创建时间倒序。
	// 只用于展示与选择撤销对象；返回的会话不能代替 Get 做授权判定，
	// 且 ID 恒为空——展示列表不得成为口令泄漏面。
	ListByUser(ctx context.Context, tenantID, userID string) ([]Session, error)
	// PruneStaleSessions 删除用户在租户下凭据代际低于 currentVersion 的会话，
	// 返回删除的会话数。这是改密/重置后的专用清理能力：直接按会话存储的
	// CredentialVersion 判定，不依赖展示列表的版本过滤（否则代际递增后
	// 旧会话被过滤掉就永远无法枚举删除），也不删除 >= currentVersion 的新代际
	// 会话；幂等，重复调用返回 0。
	PruneStaleSessions(ctx context.Context, tenantID, userID string, currentVersion int64) (int, error)
}

// RedisStore 用 Redis 存储 SSO Session。
//
// 键布局（三者同租户、同生命周期，缺一不可）：
//
//	iam:sso:{tenant}:{digest}          会话 JSON，TTL = 会话 TTL
//	iam:sso-handle:{tenant}:{handle}   句柄 → 口令摘要，TTL = 会话 TTL + 1h
//	iam:sso-user:{tenant}:{user}       用户索引 ZSET，member = 句柄，score = 到期毫秒
//
// 用户索引必须是 ZSET 而不是 Set：score 携带到期时刻，读写路径都能用
// ZREMRANGEBYSCORE 一次裁掉已过期成员，索引规模因此与「仍存活的会话」同尺度，
// 不会随 Touch 不断延长 TTL 而堆成只增不减的僵尸集合并让每次读取逐条 GET（AUTH-18）。
type RedisStore struct {
	rdb *redis.Client
}

func NewRedisStore(rdb *redis.Client) *RedisStore {
	return &RedisStore{rdb: rdb}
}

// sessionKey 以口令摘要为键：明文口令入 key 会让 Redis 快照直接等价于
// 一批可冒用的会话。摘要不可逆，快照本身不再是凭证。
func sessionKey(tenantID, tokenDigest string) string {
	return sessionKeyPrefix(tenantID) + tokenDigest
}

// sessionKeyPrefix 是会话键的租户前缀。脚本内淘汰旧会话时要按摘要拼接键，
// 前缀仍由这里定义，命名规则只有一份。
func sessionKeyPrefix(tenantID string) string {
	return "iam:sso:" + tenantID + ":"
}

// handleKey 把公开句柄映射到口令摘要，只在设备列表与按句柄撤销时使用，
// 让管理面不必接触口令也能定位会话。
func handleKey(tenantID, handle string) string {
	return handleKeyPrefix(tenantID) + handle
}

// handleKeyPrefix 是句柄映射键的租户前缀，理由同 sessionKeyPrefix。
func handleKeyPrefix(tenantID string) string {
	return "iam:sso-handle:" + tenantID + ":"
}

// userIndexKey 记录用户的所有会话句柄，便于批量撤销（ZSET：score 为到期毫秒）。
func userIndexKey(tenantID, userID string) string {
	return fmt.Sprintf("iam:sso-user:%s:%s", tenantID, userID)
}

// handleKeys 把一组句柄展开成句柄映射键，供批量 MGET。
func handleKeys(tenantID string, handles []string) []string {
	keys := make([]string, 0, len(handles))
	for _, handle := range handles {
		keys = append(keys, handleKey(tenantID, handle))
	}
	return keys
}

// expiryScore 把会话到期时刻写成索引分数。用毫秒整数而不是浮点秒，
// ZREMRANGEBYSCORE 才能用同一个刻度精确裁掉「已经过期」的成员。
func expiryScore(t time.Time) float64 { return float64(t.UnixMilli()) }

// newSecret 生成 n 字节随机值并做 URL 安全编码。
func newSecret(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// authFacts 从 context 取出签发边界写入的认证事实。
// 只有 sessionissue 会在建立会话前写入它；缺失时保持空事实（旧会话语义），
// 绝不在这里读取当前用户的因子状态去「补齐」保证。
func authFacts(ctx context.Context) (methods []string, authTime time.Time, userVerified bool) {
	c, ok := authn.FromContext(ctx)
	if !ok {
		return nil, time.Time{}, false
	}
	return append([]string(nil), c.Methods...), c.AuthTime, c.UserVerified
}

// createScript 把「裁掉过期索引成员 → 为并发上限腾位置 → 写入会话」合成一次
// 原子操作。拆成多条命令时，并发登录会各自读到「还有空位」而一起越过
// MaxSessions（AUTH-18 的 TOCTOU）；放脚本里，上限判定与写入之间没有窗口。
//
// 淘汰在写入新会话之前进行：只从既有会话里按到期时刻升序淘汰，
// 刚签发的会话永不参与淘汰——否则「新会话 TTL 比旧会话短」时用户会拿到
// 一个当场失效的 Cookie。
//
// ARGV：1 会话 JSON，2 口令摘要，3 公开句柄，4 会话 TTL(ms)，5 索引 TTL(ms)，
// 6 MaxSessions（0 = 不限），7 当前毫秒，8 到期毫秒，9 会话键前缀，10 句柄键前缀。
// 数字一律以字符串传入再 tonumber，避免 Lua 数值经驱动格式化后丢精度。
var createScript = redis.NewScript(`
local sessionKey, handleKey, indexKey = KEYS[1], KEYS[2], KEYS[3]
local payload, digest, handle = ARGV[1], ARGV[2], ARGV[3]
local sessionTtlMs, indexTtlMs = ARGV[4], ARGV[5]
local maxSessions = tonumber(ARGV[6])
local nowMs, expiryMs = ARGV[7], ARGV[8]
local sessionPrefix, handlePrefix = ARGV[9], ARGV[10]

redis.call('ZREMRANGEBYSCORE', indexKey, '-inf', nowMs)

if maxSessions > 0 then
  while redis.call('ZCARD', indexKey) >= maxSessions do
    local popped = redis.call('ZPOPMIN', indexKey)
    if #popped == 0 then
      break
    end
    local victimHandle = popped[1]
    local victimKey = handlePrefix .. victimHandle
    local victimDigest = redis.call('GET', victimKey)
    if victimDigest then
      redis.call('DEL', sessionPrefix .. victimDigest)
    end
    redis.call('DEL', victimKey)
  end
end

redis.call('SET', sessionKey, payload, 'PX', sessionTtlMs)
redis.call('SET', handleKey, digest, 'PX', indexTtlMs)
redis.call('ZADD', indexKey, expiryMs, handle)
-- 用户索引被同用户所有会话共享：只延长到能覆盖新会话，不能因短会话把
-- 仍在存活的长会话索引 TTL 缩短，否则列表/批量撤销/并发上限会漏计。
local indexPttl = redis.call('PTTL', indexKey)
if indexPttl < 0 or indexPttl < tonumber(indexTtlMs) then
  redis.call('PEXPIRE', indexKey, indexTtlMs)
end
return 1
`)

func (s *RedisStore) Create(ctx context.Context, tenantID, userID string, ttl time.Duration) (*Session, error) {
	token, err := newSecret(32)
	if err != nil {
		return nil, err
	}
	// 句柄是公开值，长度不必等同于口令；16 字节足以在租户内唯一且不泄漏任何口令信息。
	handle, err := newSecret(16)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	sess := &Session{
		ID: token, Handle: handle, TokenDigest: onetime.Digest(token),
		TenantID: tenantID, UserID: userID, CreatedAt: now, ExpiresAt: now.Add(ttl),
	}
	sess.CredentialVersion = domain.CredentialVersionFromContext(ctx)
	sess.Methods, sess.AuthTime, sess.UserVerified = authFacts(ctx)
	device := deviceFromContext(ctx)
	sess.IP, sess.UserAgent = device.IP, device.UserAgent
	policy := policyFromContext(ctx)
	sess.LastActiveAt = now
	sess.MaxSessions = policy.MaxSessions
	sess.IdleTimeout = policy.IdleTimeout
	sess.AbsoluteTimeout = policy.AbsoluteTimeout
	sess.Federation = federationBindingFromContext(ctx)
	raw, err := json.Marshal(sess)
	if err != nil {
		return nil, err
	}
	// 非正 TTL 退化成最短存活期而不是「永久会话」：脚本里的 PX 0 会写入立即过期的键，
	// 与 MemoryStore 的 ExpiresAt=now 语义一致，都不会留下一个永不过期的会话。
	sessionTTL := ttl.Milliseconds()
	if sessionTTL <= 0 {
		sessionTTL = 1
	}
	indexTTL := ttl + time.Hour
	// 列表读取/淘汰任一失败都让签发整体失败（fail-closed），不会静默跳过上限。
	if err := createScript.Run(ctx, s.rdb,
		[]string{sessionKey(tenantID, sess.TokenDigest), handleKey(tenantID, handle), userIndexKey(tenantID, userID)},
		string(raw), sess.TokenDigest, handle,
		sessionTTL, indexTTL.Milliseconds(), policy.MaxSessions,
		now.UnixMilli(), sess.ExpiresAt.UnixMilli(),
		sessionKeyPrefix(tenantID), handleKeyPrefix(tenantID),
	).Err(); err != nil {
		return nil, err
	}
	return sess, nil
}

func (s *RedisStore) Get(ctx context.Context, tenantID, sessionToken string) (*Session, error) {
	digest := onetime.Digest(sessionToken)
	raw, err := s.rdb.Get(ctx, sessionKey(tenantID, digest)).Result()
	if err == redis.Nil {
		return nil, ErrNoSession
	}
	if err != nil {
		return nil, err
	}
	var session Session
	if json.Unmarshal([]byte(raw), &session) != nil || session.TenantID != tenantID || session.TokenDigest != digest {
		return nil, ErrNoSession
	}
	if session.expiredByPolicy(time.Now()) {
		// 策略性失效同样要清掉键与索引，避免 ListByUser 永远看到失效条目。
		_ = s.Delete(ctx, tenantID, sessionToken)
		return nil, ErrNoSession
	}
	// 口令只回填给持有它的调用方；它从未出现在 Redis 里。
	session.ID = sessionToken
	return &session, nil
}

// GetByHandle 走 句柄 → 口令摘要 → 会话 的两跳读取。热路径（Cookie 校验）仍然
// 是一跳，句柄间接层只服务设备列表与按句柄撤销。
func (s *RedisStore) GetByHandle(ctx context.Context, tenantID, handle string) (*Session, error) {
	if handle == "" {
		return nil, ErrNoSession
	}
	digest, err := s.rdb.Get(ctx, handleKey(tenantID, handle)).Result()
	if err == redis.Nil {
		return nil, ErrNoSession
	}
	if err != nil {
		return nil, err
	}
	raw, err := s.rdb.Get(ctx, sessionKey(tenantID, digest)).Result()
	if err == redis.Nil {
		return nil, ErrNoSession
	}
	if err != nil {
		return nil, err
	}
	var session Session
	if json.Unmarshal([]byte(raw), &session) != nil || session.TenantID != tenantID || session.Handle != handle {
		return nil, ErrNoSession
	}
	if session.expiredByPolicy(time.Now()) {
		_ = s.DeleteByHandle(ctx, tenantID, handle)
		return nil, ErrNoSession
	}
	return &session, nil
}

// listScript 先裁掉已过期成员再返回剩余句柄：索引不会留下只增不减的僵尸项，
// 而列出用户的会话也只需这一次往返，不再为每个句柄各发一次读命令。
var listScript = redis.NewScript(`
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1])
return redis.call('ZRANGE', KEYS[1], '0', '-1')
`)

func (s *RedisStore) ListByUser(ctx context.Context, tenantID, userID string) ([]Session, error) {
	key := userIndexKey(tenantID, userID)
	now := time.Now().UTC()
	handles, err := listScript.Run(ctx, s.rdb, []string{key}, now.UnixMilli()).StringSlice()
	if err != nil {
		return nil, err
	}
	if len(handles) == 0 {
		return nil, nil
	}
	// 两跳批量读取：句柄 → 摘要，摘要 → 会话 JSON。往返次数与会话数无关。
	digests, err := s.rdb.MGet(ctx, handleKeys(tenantID, handles)...).Result()
	if err != nil {
		return nil, err
	}
	sessionKeys := make([]string, 0, len(handles))
	owners := make([]string, 0, len(handles))
	stale := make([]interface{}, 0)
	for i, value := range digests {
		digest, ok := value.(string)
		if !ok || digest == "" {
			// 句柄映射已随 TTL 消失而索引项还在。
			stale = append(stale, handles[i])
			continue
		}
		sessionKeys = append(sessionKeys, sessionKey(tenantID, digest))
		owners = append(owners, handles[i])
	}
	var raws []interface{}
	if len(sessionKeys) > 0 {
		if raws, err = s.rdb.MGet(ctx, sessionKeys...).Result(); err != nil {
			return nil, err
		}
	}
	out := make([]Session, 0, len(raws))
	for i, value := range raws {
		payload, ok := value.(string)
		if !ok || payload == "" {
			stale = append(stale, owners[i])
			continue
		}
		var sess Session
		if json.Unmarshal([]byte(payload), &sess) != nil {
			stale = append(stale, owners[i])
			continue
		}
		// 索引残留的过期/错配条目一律摘掉：它们既不该展示，也不该再被批量撤销扫到。
		if sess.TenantID != tenantID || sess.UserID != userID || sess.Handle != owners[i] {
			stale = append(stale, owners[i])
			continue
		}
		if sess.expiredByPolicy(now) {
			stale = append(stale, owners[i])
			continue
		}
		sess.ID = "" // 列表永远不携带口令
		out = append(out, sess)
	}
	// 这次读取已经扫到这些成员，就让索引自我修复，不必等 TTL 到期才消失。
	if len(stale) > 0 {
		_ = s.rdb.ZRem(ctx, key, stale...).Err()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// touchScript 原子完成「核对会话未被并发删除/改写 → 核对句柄映射仍指向该会话
// → 续期会话、句柄与用户索引」。拆成 GET 后再 SET 时，若删除发生在两者之间，
// SET 会把已删除的会话重新写回而句柄映射已不存在（R07）；脚本内比较旧载荷做
// CAS，删除后既不续期也不复活记录。用户索引 TTL 只延长不缩短，避免同用户
// 短 TTL 会话把长 TTL 会话的索引提前过期。
//
// KEYS：1 会话键，2 句柄映射键，3 用户索引键。
// ARGV：1 读取到的旧载荷（CAS 期望值），2 续期后的新载荷，3 口令摘要，
// 4 公开句柄，5 会话 TTL(ms)，6 索引/句柄 TTL(ms)，7 到期毫秒。
// 返回：1 成功；0 载荷已被并发改写（调用方重读重试）；-1 句柄映射缺失/错配；
// -2 会话已不存在。
var touchScript = redis.NewScript(`
local sessionKey, handleKey, indexKey = KEYS[1], KEYS[2], KEYS[3]
local expected, payload, digest, handle = ARGV[1], ARGV[2], ARGV[3], ARGV[4]
local sessionTtlMs, indexTtlMs, expiryMs = ARGV[5], ARGV[6], ARGV[7]

local current = redis.call('GET', sessionKey)
if not current then
  return -2
end
if current ~= expected then
  return 0
end
local mapped = redis.call('GET', handleKey)
if not mapped or mapped ~= digest then
  redis.call('DEL', sessionKey)
  return -1
end

redis.call('SET', sessionKey, payload, 'PX', sessionTtlMs)
redis.call('PEXPIRE', handleKey, indexTtlMs)
redis.call('ZADD', indexKey, expiryMs, handle)
local indexPttl = redis.call('PTTL', indexKey)
if indexPttl < 0 or indexPttl < tonumber(indexTtlMs) then
  redis.call('PEXPIRE', indexKey, indexTtlMs)
end
return 1
`)

const touchMaxAttempts = 8

func (s *RedisStore) Touch(ctx context.Context, tenantID, sessionToken string, ttl time.Duration) error {
	// 滑动续期必须同步延长用户索引与句柄映射，否则会话仍在而枚举索引已消失，
	// 批量撤销会因查不到索引而漏掉它（N05）。
	digest := onetime.Digest(sessionToken)
	sessionTTL := ttl.Milliseconds()
	if sessionTTL <= 0 {
		sessionTTL = 1
	}
	indexTTL := ttl + time.Hour
	for attempt := 0; attempt < touchMaxAttempts; attempt++ {
		raw, err := s.rdb.Get(ctx, sessionKey(tenantID, digest)).Bytes()
		if err == redis.Nil {
			return ErrNoSession
		}
		if err != nil {
			return err
		}
		var session Session
		if json.Unmarshal(raw, &session) != nil || session.TenantID != tenantID ||
			session.UserID == "" || session.Handle == "" || session.TokenDigest != digest {
			return ErrNoSession
		}
		now := time.Now().UTC()
		if session.expiredByPolicy(now) {
			_ = s.Delete(ctx, tenantID, sessionToken)
			return ErrNoSession
		}
		// 把活跃时点固化回会话，并按新的到期时间写入；TTL 与 JSON 的 ExpiresAt 必须一致。
		session.LastActiveAt = now
		session.ExpiresAt = now.Add(ttl)
		refreshed, err := json.Marshal(&session)
		if err != nil {
			return err
		}
		// 索引分数随到期时刻一起前移，否则 ZREMRANGEBYSCORE 会把续期后的会话当过期裁掉。
		res, err := touchScript.Run(ctx, s.rdb,
			[]string{sessionKey(tenantID, digest), handleKey(tenantID, session.Handle), userIndexKey(tenantID, session.UserID)},
			string(raw), string(refreshed), digest, session.Handle,
			sessionTTL, indexTTL.Milliseconds(), session.ExpiresAt.UnixMilli(),
		).Int()
		if err != nil {
			return err
		}
		switch res {
		case 1:
			return nil
		case 0:
			// 载荷在读取与脚本之间被并发 Touch 改写：重读后再做一次 CAS。
			continue
		default:
			// 会话已删除（-2）或句柄映射已消失/错配（-1）：绝不复活。
			return ErrNoSession
		}
	}
	return fmt.Errorf("sso: session touch conflicted after %d attempts", touchMaxAttempts)
}

func (s *RedisStore) Delete(ctx context.Context, tenantID, sessionToken string) error {
	digest := onetime.Digest(sessionToken)
	raw, err := s.rdb.Get(ctx, sessionKey(tenantID, digest)).Result()
	if err != nil && err != redis.Nil {
		return err
	}
	var session Session
	_ = json.Unmarshal([]byte(raw), &session)
	pipe := s.rdb.TxPipeline()
	pipe.Del(ctx, sessionKey(tenantID, digest))
	if session.Handle != "" {
		pipe.Del(ctx, handleKey(tenantID, session.Handle))
		if session.UserID != "" {
			pipe.ZRem(ctx, userIndexKey(tenantID, session.UserID), session.Handle)
		}
	}
	_, err = pipe.Exec(ctx)
	return err
}

func (s *RedisStore) DeleteByHandle(ctx context.Context, tenantID, handle string) error {
	if handle == "" {
		return nil
	}
	digest, err := s.rdb.Get(ctx, handleKey(tenantID, handle)).Result()
	if err == redis.Nil {
		// 幂等：句柄已不存在视为删除成功。
		return nil
	}
	if err != nil {
		return err
	}
	raw, _ := s.rdb.Get(ctx, sessionKey(tenantID, digest)).Result()
	var session Session
	_ = json.Unmarshal([]byte(raw), &session)
	pipe := s.rdb.TxPipeline()
	pipe.Del(ctx, sessionKey(tenantID, digest))
	pipe.Del(ctx, handleKey(tenantID, handle))
	if session.UserID != "" {
		pipe.ZRem(ctx, userIndexKey(tenantID, session.UserID), handle)
	}
	_, err = pipe.Exec(ctx)
	return err
}

// deleteUserScript 一次性摘掉用户索引指向的全部会话：会话键、句柄映射与索引本身。
// 逐条读删会让中途失败变成「撤销了一半」，脚本要么全撤要么不动；
// 单用户会话数受 MaxSessions 约束，脚本规模有界。
//
// ARGV：1 会话键前缀，2 句柄键前缀。
var deleteUserScript = redis.NewScript(`
local indexKey = KEYS[1]
local sessionPrefix, handlePrefix = ARGV[1], ARGV[2]
local handles = redis.call('ZRANGE', indexKey, '0', '-1')
for i = 1, #handles do
  local victimKey = handlePrefix .. handles[i]
  local digest = redis.call('GET', victimKey)
  if digest then
    redis.call('DEL', sessionPrefix .. digest)
  end
  redis.call('DEL', victimKey)
end
redis.call('DEL', indexKey)
return #handles
`)

func (s *RedisStore) DeleteUserSessions(ctx context.Context, tenantID, userID string) error {
	return deleteUserScript.Run(ctx, s.rdb,
		[]string{userIndexKey(tenantID, userID)},
		sessionKeyPrefix(tenantID), handleKeyPrefix(tenantID),
	).Err()
}

// PruneStaleSessions 按存储的凭据代际清理旧会话：先取原始列表（含全部代际），
// 再逐个按公开句柄删除低于 currentVersion 的会话，保留同代际与更新代际的登录。
func (s *RedisStore) PruneStaleSessions(ctx context.Context, tenantID, userID string, currentVersion int64) (int, error) {
	sessions, err := s.ListByUser(ctx, tenantID, userID)
	if err != nil {
		return 0, err
	}
	deleted := 0
	var errs []error
	for _, session := range sessions {
		if session.CredentialVersion >= currentVersion {
			continue
		}
		if err := s.DeleteByHandle(ctx, tenantID, session.Handle); err != nil {
			errs = append(errs, err)
			continue
		}
		deleted++
	}
	return deleted, errors.Join(errs...)
}

// MemoryStore 进程内实现，仅供测试。
type MemoryStore struct {
	mu       sync.Mutex
	sessions map[string]*Session        // key: sessionKey(tenant, 口令摘要)
	handles  map[string]string          // key: handleKey(tenant, 句柄) → 会话键
	byUser   map[string]map[string]bool // key: tenant:user → 句柄集合
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		sessions: map[string]*Session{},
		handles:  map[string]string{},
		byUser:   map[string]map[string]bool{},
	}
}

func (s *MemoryStore) Create(ctx context.Context, tenantID, userID string, ttl time.Duration) (*Session, error) {
	token, err := newSecret(32)
	if err != nil {
		return nil, err
	}
	handle, err := newSecret(16)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	sess := &Session{
		ID: token, Handle: handle, TokenDigest: onetime.Digest(token),
		TenantID: tenantID, UserID: userID, CreatedAt: now, ExpiresAt: now.Add(ttl),
	}
	sess.CredentialVersion = domain.CredentialVersionFromContext(ctx)
	sess.Methods, sess.AuthTime, sess.UserVerified = authFacts(ctx)
	device := deviceFromContext(ctx)
	sess.IP, sess.UserAgent = device.IP, device.UserAgent
	policy := policyFromContext(ctx)
	sess.LastActiveAt = now
	sess.MaxSessions = policy.MaxSessions
	sess.IdleTimeout = policy.IdleTimeout
	sess.AbsoluteTimeout = policy.AbsoluteTimeout
	sess.Federation = federationBindingFromContext(ctx)
	key := tenantID + ":" + userID
	if s.byUser[key] == nil {
		s.byUser[key] = map[string]bool{}
	}
	// 与 RedisStore 同一语义：新会话入列后按创建时间淘汰最旧会话。
	if policy.MaxSessions > 0 {
		all := make([]Session, 0, len(s.byUser[key]))
		for oldHandle := range s.byUser[key] {
			if old := s.lookupLocked(tenantID, oldHandle); old != nil && !old.expiredByPolicy(now) {
				all = append(all, *old)
			}
		}
		sort.SliceStable(all, func(i, j int) bool { return all[i].CreatedAt.Before(all[j].CreatedAt) })
		for i := 0; i < len(all)+1-policy.MaxSessions && i < len(all); i++ {
			s.removeLocked(tenantID, all[i].Handle)
		}
	}
	s.sessions[sessionKey(tenantID, sess.TokenDigest)] = sess
	s.handles[handleKey(tenantID, handle)] = sessionKey(tenantID, sess.TokenDigest)
	s.byUser[key][handle] = true
	return sess, nil
}

// lookupLocked 按公开句柄取会话（调用方已持锁）。
func (s *MemoryStore) lookupLocked(tenantID, handle string) *Session {
	skey, ok := s.handles[handleKey(tenantID, handle)]
	if !ok {
		return nil
	}
	return s.sessions[skey]
}

// removeLocked 删除一个会话及其句柄映射与用户索引项（调用方已持锁）。
func (s *MemoryStore) removeLocked(tenantID, handle string) {
	hk := handleKey(tenantID, handle)
	skey, ok := s.handles[hk]
	if !ok {
		return
	}
	sess := s.sessions[skey]
	delete(s.sessions, skey)
	delete(s.handles, hk)
	if sess != nil {
		delete(s.byUser[tenantID+":"+sess.UserID], handle)
	}
}

func (s *MemoryStore) Get(ctx context.Context, tenantID, sessionToken string) (*Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sessionKey(tenantID, onetime.Digest(sessionToken))]
	if !ok || sess.expiredByPolicy(time.Now()) {
		return nil, ErrNoSession
	}
	clone := *sess
	clone.ID = sessionToken
	return &clone, nil
}

func (s *MemoryStore) GetByHandle(ctx context.Context, tenantID, handle string) (*Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.lookupLocked(tenantID, handle)
	if sess == nil || sess.expiredByPolicy(time.Now()) {
		return nil, ErrNoSession
	}
	clone := *sess
	// 句柄路径永远拿不到明文口令。
	clone.ID = ""
	return &clone, nil
}

func (s *MemoryStore) Touch(ctx context.Context, tenantID, sessionToken string, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sessionKey(tenantID, onetime.Digest(sessionToken))]
	if !ok || sess.expiredByPolicy(time.Now()) {
		// 与 RedisStore 一致：缺失或已过期的会话不能被续期/复活。
		return ErrNoSession
	}
	now := time.Now().UTC()
	sess.LastActiveAt = now
	sess.ExpiresAt = now.Add(ttl)
	return nil
}

func (s *MemoryStore) Delete(ctx context.Context, tenantID, sessionToken string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	skey := sessionKey(tenantID, onetime.Digest(sessionToken))
	if sess, ok := s.sessions[skey]; ok {
		s.removeLocked(tenantID, sess.Handle)
	}
	delete(s.sessions, skey)
	return nil
}

func (s *MemoryStore) DeleteByHandle(ctx context.Context, tenantID, handle string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removeLocked(tenantID, handle)
	return nil
}

func (s *MemoryStore) DeleteUserSessions(ctx context.Context, tenantID, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := tenantID + ":" + userID
	for handle := range s.byUser[key] {
		s.removeLocked(tenantID, handle)
	}
	delete(s.byUser, key)
	return nil
}

// PruneStaleSessions 与 RedisStore 同一语义：按存储的凭据代际清理旧会话，
// 保留同代际与更新代际的登录。
func (s *MemoryStore) PruneStaleSessions(ctx context.Context, tenantID, userID string, currentVersion int64) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	key := tenantID + ":" + userID
	var stale []string
	for handle := range s.byUser[key] {
		sess := s.lookupLocked(tenantID, handle)
		if sess == nil || sess.UserID != userID || sess.expiredByPolicy(now) {
			continue
		}
		if sess.CredentialVersion < currentVersion {
			stale = append(stale, handle)
		}
	}
	for _, handle := range stale {
		s.removeLocked(tenantID, handle)
	}
	return len(stale), nil
}

func (s *MemoryStore) ListByUser(ctx context.Context, tenantID, userID string) ([]Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	out := make([]Session, 0, len(s.byUser[tenantID+":"+userID]))
	for handle := range s.byUser[tenantID+":"+userID] {
		sess := s.lookupLocked(tenantID, handle)
		if sess == nil || sess.expiredByPolicy(now) || sess.UserID != userID {
			continue
		}
		clone := *sess
		clone.ID = "" // 列表不携带口令
		out = append(out, clone)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

var (
	_ Store = (*RedisStore)(nil)
	_ Store = (*MemoryStore)(nil)
)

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
type Session struct {
	ID                string
	TenantID          string
	UserID            string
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
//   - Get 在租户错配、会话不存在或已过期时返回 ErrNoSession；
//   - Touch 只滑动已存在且未过期的会话有效期，缺失/过期一律 ErrNoSession；
//   - Delete 与 DeleteUserSessions 幂等，且严格限定 tenantID（+ userID）范围。
//
// 能力边界（不进入跨 adapter 断言）：
//   - Redis 维护独立的用户索引，其 TTL 为会话 TTL + 1h，Touch 同步延长，
//     保证会话存续期间批量撤销能枚举到它；
//   - MemoryStore 无独立索引 TTL，过期由 Get/Touch 按 ExpiresAt 判定，
//     byUser 索引在 Delete/DeleteUserSessions 时清理。
//     两者都保证：会话存活期内（含 Touch 后）批量撤销覆盖全部会话。
type Store interface {
	Create(ctx context.Context, tenantID, userID string, ttl time.Duration) (*Session, error)
	Get(ctx context.Context, tenantID, sessionID string) (*Session, error)
	Touch(ctx context.Context, tenantID, sessionID string, ttl time.Duration) error
	Delete(ctx context.Context, tenantID, sessionID string) error
	// DeleteUserSessions 删除用户在租户下的所有会话（单点登出/改密/停用）。
	DeleteUserSessions(ctx context.Context, tenantID, userID string) error
	// ListByUser 列出用户在租户下仍未过期的会话，按创建时间倒序。
	// 只用于展示与选择撤销对象；返回的会话不能代替 Get 做授权判定。
	ListByUser(ctx context.Context, tenantID, userID string) ([]Session, error)
}

// RedisStore 用 Redis 存储 SSO Session。
type RedisStore struct {
	rdb *redis.Client
}

func NewRedisStore(rdb *redis.Client) *RedisStore {
	return &RedisStore{rdb: rdb}
}

// ssoKey 以摘要为键：sessionID 就是 iam_sso Cookie 的值，明文入 key 会让
// Redis 快照直接等价于一批可冒用的会话。
func ssoKey(tenantID, sessionID string) string {
	return fmt.Sprintf("iam:sso:%s:%s", tenantID, onetime.Digest(sessionID))
}

// userIndexKey 记录用户的所有 session ID，便于批量撤销（Set 结构）。
func userIndexKey(tenantID, userID string) string {
	return fmt.Sprintf("iam:sso-user:%s:%s", tenantID, userID)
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

func (s *RedisStore) Create(ctx context.Context, tenantID, userID string, ttl time.Duration) (*Session, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	id := base64.RawURLEncoding.EncodeToString(buf)
	now := time.Now().UTC()
	sess := &Session{ID: id, TenantID: tenantID, UserID: userID, CreatedAt: now, ExpiresAt: now.Add(ttl)}
	sess.CredentialVersion = domain.CredentialVersionFromContext(ctx)
	sess.Methods, sess.AuthTime, sess.UserVerified = authFacts(ctx)
	device := deviceFromContext(ctx)
	sess.IP, sess.UserAgent = device.IP, device.UserAgent
	policy := policyFromContext(ctx)
	sess.LastActiveAt = now
	sess.MaxSessions = policy.MaxSessions
	sess.IdleTimeout = policy.IdleTimeout
	sess.AbsoluteTimeout = policy.AbsoluteTimeout
	raw, err := json.Marshal(sess)
	if err != nil {
		return nil, err
	}
	// 并发上限在同一事务内执行：新会话入索引后，按创建时间升序淘汰超出上限的最旧会话。
	// 若列表读取失败则整个签发失败（fail-closed），不会静默跳过上限。
	pipe := s.rdb.TxPipeline()
	pipe.Set(ctx, ssoKey(tenantID, id), raw, ttl)
	pipe.SAdd(ctx, userIndexKey(tenantID, userID), id)
	pipe.Expire(ctx, userIndexKey(tenantID, userID), ttl+time.Hour)
	if policy.MaxSessions > 0 {
		stale, err := s.oldestSessions(ctx, tenantID, userID, policy.MaxSessions)
		if err != nil {
			return nil, err
		}
		for _, old := range stale {
			pipe.Del(ctx, ssoKey(tenantID, old.ID))
			pipe.SRem(ctx, userIndexKey(tenantID, userID), old.ID)
		}
	}
	if _, err := pipe.Exec(ctx); err != nil {
		return nil, err
	}
	return sess, nil
}

// oldestSessions 返回按创建时间升序排列、需要被淘汰的最旧会话。
// limit 为允许保留的会话总数；新会话尚未提交，因此调用方传 maxSessions，
// 返回的是「加上新会话后」仍超出的部分。
func (s *RedisStore) oldestSessions(ctx context.Context, tenantID, userID string, keep int) ([]Session, error) {
	all, err := s.ListByUser(ctx, tenantID, userID)
	if err != nil {
		return nil, err
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].CreatedAt.Before(all[j].CreatedAt) })
	excess := len(all) + 1 - keep
	if excess <= 0 {
		return nil, nil
	}
	return all[:excess], nil
}

func (s *RedisStore) Get(ctx context.Context, tenantID, sessionID string) (*Session, error) {
	raw, err := s.rdb.Get(ctx, ssoKey(tenantID, sessionID)).Result()
	if err == redis.Nil {
		return nil, ErrNoSession
	}
	if err != nil {
		return nil, err
	}
	var session Session
	if json.Unmarshal([]byte(raw), &session) != nil || session.TenantID != tenantID || session.ID != sessionID {
		return nil, ErrNoSession
	}
	if session.expiredByPolicy(time.Now()) {
		// 策略性失效同样要清掉键与索引，避免 ListByUser 永远看到失效条目。
		_ = s.Delete(ctx, tenantID, sessionID)
		return nil, ErrNoSession
	}
	return &session, nil
}

func (s *RedisStore) ListByUser(ctx context.Context, tenantID, userID string) ([]Session, error) {
	key := userIndexKey(tenantID, userID)
	ids, err := s.rdb.SMembers(ctx, key).Result()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	out := make([]Session, 0, len(ids))
	for _, id := range ids {
		sess, err := s.Get(ctx, tenantID, id)
		if errors.Is(err, ErrNoSession) {
			// 索引残留的过期/错配条目不展示，也不在这里清理——清理属写路径。
			continue
		}
		if err != nil {
			return nil, err
		}
		if sess.UserID != userID || !sess.ExpiresAt.After(now) {
			continue
		}
		out = append(out, *sess)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (s *RedisStore) Touch(ctx context.Context, tenantID, sessionID string, ttl time.Duration) error {
	// 滑动续期必须同步延长用户索引，否则会话仍在而枚举索引已消失，
	// 批量撤销会因查不到索引而漏掉它（N05）。
	raw, err := s.rdb.Get(ctx, ssoKey(tenantID, sessionID)).Bytes()
	if err == redis.Nil {
		return ErrNoSession
	}
	if err != nil {
		return err
	}
	var session Session
	if json.Unmarshal(raw, &session) != nil || session.UserID == "" || session.ID != sessionID {
		return ErrNoSession
	}
	now := time.Now().UTC()
	if session.expiredByPolicy(now) {
		_ = s.Delete(ctx, tenantID, sessionID)
		return ErrNoSession
	}
	// 把活跃时点固化回会话，并按新的到期时间写入；TTL 与 JSON 的 ExpiresAt 必须一致。
	session.LastActiveAt = now
	session.ExpiresAt = now.Add(ttl)
	refreshed, err := json.Marshal(&session)
	if err != nil {
		return err
	}
	pipe := s.rdb.TxPipeline()
	pipe.Set(ctx, ssoKey(tenantID, sessionID), refreshed, ttl)
	pipe.Expire(ctx, userIndexKey(tenantID, session.UserID), ttl+time.Hour)
	_, err = pipe.Exec(ctx)
	return err
}

func (s *RedisStore) Delete(ctx context.Context, tenantID, sessionID string) error {
	raw, err := s.rdb.Get(ctx, ssoKey(tenantID, sessionID)).Result()
	if err != nil && err != redis.Nil {
		return err
	}
	pipe := s.rdb.TxPipeline()
	pipe.Del(ctx, ssoKey(tenantID, sessionID))
	var session Session
	_ = json.Unmarshal([]byte(raw), &session)
	userID := session.UserID
	if userID != "" {
		pipe.SRem(ctx, userIndexKey(tenantID, userID), sessionID)
	}
	_, err = pipe.Exec(ctx)
	return err
}

func (s *RedisStore) DeleteUserSessions(ctx context.Context, tenantID, userID string) error {
	key := userIndexKey(tenantID, userID)
	ids, err := s.rdb.SMembers(ctx, key).Result()
	if err != nil {
		return err
	}
	pipe := s.rdb.TxPipeline()
	for _, id := range ids {
		pipe.Del(ctx, ssoKey(tenantID, id))
	}
	pipe.Del(ctx, key)
	_, err = pipe.Exec(ctx)
	return err
}

// MemoryStore 进程内实现，仅供测试。
type MemoryStore struct {
	mu       sync.Mutex
	sessions map[string]*Session
	byUser   map[string]map[string]bool
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{sessions: map[string]*Session{}, byUser: map[string]map[string]bool{}}
}

func (s *MemoryStore) Create(ctx context.Context, tenantID, userID string, ttl time.Duration) (*Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := fmt.Sprintf("sess_%d", len(s.sessions)+1)
	now := time.Now().UTC()
	sess := &Session{ID: id, TenantID: tenantID, UserID: userID, CreatedAt: now, ExpiresAt: now.Add(ttl)}
	sess.CredentialVersion = domain.CredentialVersionFromContext(ctx)
	sess.Methods, sess.AuthTime, sess.UserVerified = authFacts(ctx)
	device := deviceFromContext(ctx)
	sess.IP, sess.UserAgent = device.IP, device.UserAgent
	policy := policyFromContext(ctx)
	sess.LastActiveAt = now
	sess.MaxSessions = policy.MaxSessions
	sess.IdleTimeout = policy.IdleTimeout
	sess.AbsoluteTimeout = policy.AbsoluteTimeout
	key := tenantID + ":" + userID
	if s.byUser[key] == nil {
		s.byUser[key] = map[string]bool{}
	}
	// 与 RedisStore 同一语义：新会话入列后按创建时间淘汰最旧会话。
	if policy.MaxSessions > 0 {
		all := make([]Session, 0, len(s.byUser[key]))
		for oldID := range s.byUser[key] {
			if old, ok := s.sessions[ssoKey(tenantID, oldID)]; ok && !old.expiredByPolicy(now) {
				all = append(all, *old)
			}
		}
		sort.SliceStable(all, func(i, j int) bool { return all[i].CreatedAt.Before(all[j].CreatedAt) })
		for i := 0; i < len(all)+1-policy.MaxSessions && i < len(all); i++ {
			delete(s.sessions, ssoKey(tenantID, all[i].ID))
			delete(s.byUser[key], all[i].ID)
		}
	}
	s.sessions[ssoKey(tenantID, id)] = sess
	s.byUser[key][id] = true
	return sess, nil
}

func (s *MemoryStore) Get(ctx context.Context, tenantID, sessionID string) (*Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[ssoKey(tenantID, sessionID)]
	if !ok || sess.expiredByPolicy(time.Now()) {
		return nil, ErrNoSession
	}
	clone := *sess
	return &clone, nil
}

func (s *MemoryStore) Touch(ctx context.Context, tenantID, sessionID string, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[ssoKey(tenantID, sessionID)]
	if !ok || sess.expiredByPolicy(time.Now()) {
		// 与 RedisStore 一致：缺失或已过期的会话不能被续期/复活。
		return ErrNoSession
	}
	now := time.Now().UTC()
	sess.LastActiveAt = now
	sess.ExpiresAt = now.Add(ttl)
	return nil
}

func (s *MemoryStore) Delete(ctx context.Context, tenantID, sessionID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess, ok := s.sessions[ssoKey(tenantID, sessionID)]; ok {
		delete(s.byUser[tenantID+":"+sess.UserID], sessionID)
	}
	delete(s.sessions, ssoKey(tenantID, sessionID))
	return nil
}

func (s *MemoryStore) DeleteUserSessions(ctx context.Context, tenantID, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := tenantID + ":" + userID
	for id := range s.byUser[key] {
		delete(s.sessions, ssoKey(tenantID, id))
	}
	delete(s.byUser, key)
	return nil
}

func (s *MemoryStore) ListByUser(ctx context.Context, tenantID, userID string) ([]Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	out := make([]Session, 0, len(s.byUser[tenantID+":"+userID]))
	for id := range s.byUser[tenantID+":"+userID] {
		sess, ok := s.sessions[ssoKey(tenantID, id)]
		if !ok || sess.expiredByPolicy(now) || sess.UserID != userID {
			continue
		}
		out = append(out, *sess)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

var (
	_ Store = (*RedisStore)(nil)
	_ Store = (*MemoryStore)(nil)
)

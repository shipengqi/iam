package oidc

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/redis/go-redis/v9"
)

// DefaultRefreshTTL 是 refresh 未指定寿命时的兜底值，与 domain 的安全基线同源。
// 正常签发路径总是显式传入租户策略算出的寿命；这里只在调用方漏传时兜底。
const DefaultRefreshTTL = time.Duration(domain.DefaultRefreshTTLSeconds) * time.Second

type refreshRecord struct {
	Scope             string
	Resource          string
	RedirectURI       string
	UserID            string    `json:"user_id"`
	TenantID          string    `json:"tenant_id"`
	ClientID          string    `json:"client_id"`
	SessionID         string    `json:"session_id"`
	FamilyID          string    `json:"family_id"`
	Methods           []string  `json:"methods,omitempty"`
	UserVerified      bool      `json:"user_verified,omitempty"`
	AuthTime          time.Time `json:"auth_time,omitempty"`
	CNFJKT            string    `json:"cnf_jkt,omitempty"`
	PolicyVersion     int64     `json:"policy_version"`
	CredentialVersion int64     `json:"credential_version"`
	IssuedAt          int64     `json:"issued_at"`
	ExpiresAt         time.Time `json:"expires_at"`
	Used              bool      `json:"used,omitempty"` // 已被轮换消费
	UsedAt            time.Time `json:"used_at,omitempty"`
	RequestID         string    `json:"request_id,omitempty"`
	Fingerprint       string    `json:"fingerprint,omitempty"`
	Revoked           bool      `json:"revoked,omitempty"` // 显式单 Token 撤销，不触发 family 重放
}

// revocationReader 是 C3 撤销状态的读侧子集（duck typing，避免改 RevocationStore 接口）。
// 生产注入 oidc.RedisRevocationStore，与 RedisSink 的写侧共享同一份 user marker。
type revocationReader interface {
	IsRevoked(ctx context.Context, claims TokenClaims) (bool, error)
}

// RedisRefreshStore 用 onetime.Credential 实现 refresh token 轮换：
// token key 存「active 条目」或「used 标记」。Take 拿到 used 标记即为重放。
//
// 撤销的唯一真相源是 C3 写入的 oidc.RevocationStore user marker：
// Rotate 读侧强制查询 IsRevoked 且 fail-closed（查询错误/未注入均 503），
// 本 store 不再维护任何本地 family 标记，也不自己判「未撤销」。
type RedisRefreshStore struct {
	cred       onetime.Credential
	revocation platformcred.SubjectRevocation
	gate       credentialgate.Gate
	commit     refreshCommitState
}

// NewRefreshStore builds an isolated store whose gate only reads the supplied
// revocation store. Production uses NewVersionedRefreshStore instead.
func NewRefreshStore(cred onetime.Credential, revocation platformcred.SubjectRevocation, revocations revocationReader) *RedisRefreshStore {
	return &RedisRefreshStore{cred: cred, revocation: revocation, gate: NewTestGateWithRevocationRequired(revocations)}
}

// NewVersionedRefreshStore uses the production gate. Every credential decision
// in the rotation and commit paths crosses that one seam.
func NewVersionedRefreshStore(cred onetime.Credential, revocation platformcred.SubjectRevocation,
	gate credentialgate.Gate, commit refreshCommitState) *RedisRefreshStore {
	if gate == nil || commit == nil {
		panic("oidc: refresh store dependencies required")
	}
	return &RedisRefreshStore{cred: cred, revocation: revocation, gate: gate, commit: commit}
}

// NewRedisRefreshStore 是生产便捷构造：Redis backend + C3 写侧 + C3 读侧（同一个 RevocationStore）。
func NewRedisRefreshStore(rdb *redis.Client, revocation platformcred.SubjectRevocation, revocations revocationReader) *RedisRefreshStore {
	return NewRefreshStore(onetime.New(onetime.NewRedisBackend(rdb), onetime.DefaultMaxAttempts), revocation, revocations)
}

// MemoryRefreshStore 是测试用进程内实现（基于 MemoryBackend）。
type MemoryRefreshStore = RedisRefreshStore

// NewMemoryRefreshStore 构造基于 MemoryBackend 的测试 store。
// 读写两侧共享同一个 MemoryRevocationStore，让测试中的「撤销唯一真相源」与生产一致。
func NewMemoryRefreshStore() *MemoryRefreshStore {
	store := NewMemoryRevocationStore()
	revocation := platformcred.New(memoryRevocationSink{store: store}, nil, DefaultRevocationTTL)
	one := onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts)
	result := NewRefreshStore(one, revocation, store)
	result.commit = newMemoryCommitBackendWithWriter(one)
	return result
}

// memoryRevocationSink 把内存 RevocationStore 适配为 C3 Sink，仅供测试工厂使用；
// 它不引入任何第二状态，写入目标就是读侧查询的同一个 store。
type memoryRevocationSink struct{ store RevocationStore }

func (s memoryRevocationSink) BumpCredentialVersion(context.Context, platformcred.Scope) error {
	return nil // 内存工厂无权威 DB；账号范围用例必须注入真实 checker/sink。
}

func (s memoryRevocationSink) RevokeUser(ctx context.Context, scope platformcred.Scope, ttl time.Duration) error {
	return s.store.RevokeUser(ctx, scope.TenantID, scope.UserID, ttl)
}

func (memoryRevocationSink) DeleteUserSessions(context.Context, platformcred.Scope) error { return nil }

func (s memoryRevocationSink) RevokeSession(ctx context.Context, scope platformcred.Scope, ttl time.Duration) error {
	return s.store.RevokeSession(ctx, scope.TenantID, scope.SessionID, ttl)
}

func (s memoryRevocationSink) RevokeFamily(ctx context.Context, scope platformcred.Scope, ttl time.Duration) error {
	return s.store.RevokeFamily(ctx, scope.TenantID, scope.FamilyID, ttl)
}

func (s memoryRevocationSink) RevokeJTI(ctx context.Context, scope platformcred.Scope, ttl time.Duration) error {
	return s.store.RevokeJTI(ctx, scope.JTI, ttl)
}

func (memoryRevocationSink) DeleteSession(context.Context, platformcred.Scope) error { return nil }

var _ platformcred.Sink = memoryRevocationSink{}

// refreshTokenKey 以摘要为键：Redis 快照泄露不得直接得到可用的 refresh token。
func refreshTokenKey(token string) string { return "iam:oidc:refresh:" + onetime.Digest(token) }

type refreshFamilyKey struct{}

// WithRefreshFamily 把 family 标识约束在一次签发/轮换边界内；
// 缺失时第一条 token 的明文 token 本身就是 family ID。
func WithRefreshFamily(ctx context.Context, familyID string) context.Context {
	return context.WithValue(ctx, refreshFamilyKey{}, familyID)
}

func refreshFamilyFromContext(ctx context.Context) string {
	familyID, _ := ctx.Value(refreshFamilyKey{}).(string)
	return familyID
}

// ErrRefreshInvalid 是「refresh token 凭证失效」的统一 sentinel（不存在/过期/
// 已撤销/重放/缺失）。token handler 据此返回 401，使客户端 SDK 能区分
// 「凭证失效 → 重登」与「服务不可用 → 保留状态可重试」。
// 注意：撤销/重放状态查询失败是 503（服务不可用），绝不包装为此 sentinel。
var ErrRefreshInvalid = errors.New("refresh token invalid")

// errRefreshTokenNotFound 是「refresh token 不存在/已过期」的领域错误，文案沿用历史值。
// 用 %w 包装 sentinel，使 Flow.Refresh 能统一判定；errors.Is 对历史文案仍成立。
var errRefreshTokenNotFound = fmt.Errorf("%w: not found or expired", ErrRefreshInvalid)

// refreshPolicy 声明本 adapter 的领域策略：token 缺失是领域错误，存储故障只能是 503。
// 四态到语义的对应由 onetime 唯一决定。
var refreshPolicy = onetime.Policy{
	NotFound: errRefreshTokenNotFound,
	Message:  "credential store temporarily unavailable",
	Details:  map[string]any{"kind": "refresh_token"},
}

// Save 写入 active 条目；issuedAt 由调用方显式给出（生产为 time.Now().Unix()），
// 使 C3 marker 可以按 iat 比较区分「撤销前签发」与「撤销后重新签发」。
func (s *RedisRefreshStore) Save(ctx context.Context, token, userID, tenantID, clientID, sessionID string,
	policyVersion int64, issuedAt int64, ttl time.Duration) error {
	if s == nil || s.cred == nil {
		return errors.New("oidc: refresh store not configured")
	}
	if token == "" || userID == "" || tenantID == "" {
		return errors.New("oidc: empty token/user/tenant")
	}
	if ttl <= 0 {
		ttl = DefaultRefreshTTL
	}
	familyID := refreshFamilyFromContext(ctx)
	if familyID == "" {
		familyID = token
	}
	auth := authorizationFromContext(ctx)
	rec := refreshRecord{
		Scope: auth.Scope, Resource: auth.Resource, RedirectURI: auth.RedirectURI,
		Methods: append([]string(nil), auth.Methods...), UserVerified: auth.UserVerified, AuthTime: auth.AuthTime,
		CNFJKT:            DPoPJKTFromContext(ctx),
		CredentialVersion: domain.CredentialVersionFromContext(ctx),
		UserID:            userID, TenantID: tenantID, ClientID: clientID,
		SessionID: sessionID, FamilyID: familyID, PolicyVersion: policyVersion,
		IssuedAt: issuedAt, ExpiresAt: time.Now().Add(ttl), Used: false,
	}
	return s.cred.Issue(ctx, refreshTokenKey(token), rec, ttl)
}

// Commit 是 prepare-then-conditional-commit 轮换；生命周期属于 refreshOperation。
func (s *RedisRefreshStore) Commit(ctx context.Context, token, clientID, requestID, fingerprint string,
	prepare func(newToken string, facts RefreshFacts) (*TokenResponse, time.Time, error)) (*TokenResponse, error) {
	return s.operation().Commit(ctx, token, clientID, requestID, fingerprint, prepare)
}

// Revoke 显式撤销单个 token：标记为 Revoked 而不是 Used，避免后续重试
// 被误判为轮换链重放并扩大到整个 family。
//
// 返回 true 表示本次调用新撤销了它。已撤销的 token 不重写记录，也不把结果
// 说成「刚撤销」，因此撤销端点对重复请求是幂等的。存储不可用是错误而不是
// 「不存在」——否则 503 会被伪装成「已撤销」。
func (s *RedisRefreshStore) Revoke(ctx context.Context, token string) (bool, error) {
	if s == nil || s.cred == nil || token == "" {
		return false, errors.New("oidc: refresh store not configured or empty token")
	}
	existing, err := s.inspectRecord(ctx, token)
	switch {
	case err == nil:
		if existing.Revoked {
			return false, nil
		}
	case errors.Is(err, errRefreshTokenNotFound):
		// 凭证已不存在时，写入短 TTL 的显式撤销标记，防止旧 token 被重建后使用。
		existing = refreshRecord{ExpiresAt: time.Now().Add(DefaultRefreshTTL)}
	default:
		return false, err
	}
	existing.Revoked = true
	existing.Used = false
	ttl := time.Until(existing.ExpiresAt)
	if ttl <= 0 {
		ttl = DefaultRefreshTTL
	}
	if err := s.cred.Issue(ctx, refreshTokenKey(token), existing, ttl); err != nil {
		return false, err
	}
	return true, nil
}

var (
	_ RefreshStore     = (*RedisRefreshStore)(nil)
	_ revocationReader = (*RedisRevocationStore)(nil)
	_ revocationReader = (*MemoryRevocationStore)(nil)
)

func (s *RedisRefreshStore) inspectRecord(ctx context.Context, token string) (refreshRecord, error) {
	var rec refreshRecord
	inspector, ok := s.cred.(onetime.Inspector)
	if !ok {
		return rec, response.NewAPIError(response.CodeStateUnavailable, "refresh inspection unavailable", nil)
	}
	if err := inspector.Inspect(ctx, refreshTokenKey(token), &rec).Resolve(refreshPolicy); err != nil {
		return rec, err
	}
	return rec, nil
}

func (s *RedisRefreshStore) Inspect(ctx context.Context, token string) (AuthRequest, error) {
	rec, err := s.inspectRecord(ctx, token)
	if err != nil {
		return AuthRequest{}, err
	}
	return AuthRequest{
		TenantID: rec.TenantID, ClientID: rec.ClientID, Scope: rec.Scope,
		Resource: rec.Resource, RedirectURI: rec.RedirectURI,
		UserVerified: rec.UserVerified, CNFJKT: rec.CNFJKT,
	}, nil
}

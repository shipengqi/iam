package oidc

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/redis/go-redis/v9"
)

// DefaultRefreshTTL 与 Flow 的默认 refresh TTL 对齐；用于「已用」标记的保留期。
const DefaultRefreshTTL = 7 * 24 * time.Hour

type refreshRecord struct {
	Scope             string
	Resource          string
	RedirectURI       string
	UserID            string    `json:"user_id"`
	TenantID          string    `json:"tenant_id"`
	ClientID          string    `json:"client_id"`
	SessionID         string    `json:"session_id"`
	PolicyVersion     int64     `json:"policy_version"`
	CredentialVersion int64     `json:"credential_version"`
	IssuedAt          int64     `json:"issued_at"`
	ExpiresAt         time.Time `json:"expires_at"`
	Used              bool      `json:"used,omitempty"`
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
	cred              onetime.Credential
	revocation        platformcred.SubjectRevocation
	revocations       revocationReader
	credentialChecker credentialstate.Checker
}

// NewRefreshStore 是规范构造函数；revocations 生产必须注入，nil 时 Rotate fail-closed。
func NewRefreshStore(cred onetime.Credential, revocation platformcred.SubjectRevocation, revocations revocationReader) *RedisRefreshStore {
	return &RedisRefreshStore{cred: cred, revocation: revocation, revocations: revocations}
}

func NewVersionedRefreshStore(cred onetime.Credential, revocation platformcred.SubjectRevocation, revocations revocationReader, checker credentialstate.Checker) *RedisRefreshStore {
	if checker == nil {
		panic("oidc: credential checker required")
	}
	store := NewRefreshStore(cred, revocation, revocations)
	store.credentialChecker = checker
	return store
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
	return NewRefreshStore(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts), revocation, store)
}

// memoryRevocationSink 把内存 RevocationStore 适配为 C3 Sink，仅供测试工厂使用；
// 它不引入任何第二状态，写入目标就是读侧查询的同一个 store。
type memoryRevocationSink struct{ store RevocationStore }

func (s memoryRevocationSink) RevokeUser(ctx context.Context, scope platformcred.Scope, ttl time.Duration) error {
	return s.store.RevokeUser(ctx, scope.TenantID, scope.UserID, ttl)
}

func (memoryRevocationSink) DeleteUserSessions(context.Context, platformcred.Scope) error { return nil }

func (s memoryRevocationSink) RevokeSession(ctx context.Context, scope platformcred.Scope, ttl time.Duration) error {
	return s.store.RevokeSession(ctx, scope.TenantID, scope.SessionID, ttl)
}

func (s memoryRevocationSink) RevokeJTI(ctx context.Context, scope platformcred.Scope, ttl time.Duration) error {
	return s.store.RevokeJTI(ctx, scope.JTI, ttl)
}

var _ platformcred.Sink = memoryRevocationSink{}

func refreshTokenKey(token string) string { return "iam:oidc:refresh:" + token }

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
	rec := refreshRecord{
		Scope: authorizationFromContext(ctx).Scope, Resource: authorizationFromContext(ctx).Resource, RedirectURI: authorizationFromContext(ctx).RedirectURI,
		CredentialVersion: domain.CredentialVersionFromContext(ctx),
		UserID:            userID, TenantID: tenantID, ClientID: clientID,
		SessionID: sessionID, PolicyVersion: policyVersion,
		IssuedAt: issuedAt, ExpiresAt: time.Now().Add(ttl), Used: false,
	}
	return s.cred.Issue(ctx, refreshTokenKey(token), rec, ttl)
}

// Rotate 校验旧 token 并轮换。
// 顺序：原子消费 -> 过期判定 -> C3 marker 读侧强制查询（fail-closed）-> 重放检测 -> 轮换。
func (s *RedisRefreshStore) Rotate(ctx context.Context, token string) (newToken, userID, tenantID, clientID, sessionID string, policyVersion, credentialVersion int64, err error) {
	zero := func(e error) (string, string, string, string, string, int64, int64, error) {
		return "", "", "", "", "", 0, 0, e
	}
	if s == nil || s.cred == nil {
		return zero(response.NewAPIError(response.CodeStateUnavailable, "refresh store not configured", nil))
	}
	if token == "" {
		return zero(fmt.Errorf("%w: token required", ErrRefreshInvalid))
	}
	key := refreshTokenKey(token)
	var rec refreshRecord
	if err := s.cred.Take(ctx, key, &rec).Resolve(refreshPolicy); err != nil {
		return zero(err)
	}
	if rec.ExpiresAt.IsZero() || time.Now().After(rec.ExpiresAt) {
		return zero(errRefreshTokenNotFound)
	}
	if s.credentialChecker != nil {
		if err := s.credentialChecker.Check(ctx, rec.TenantID, rec.UserID, rec.CredentialVersion); err != nil {
			if errors.Is(err, credentialstate.ErrInvalid) {
				return zero(ErrRefreshInvalid)
			}
			return zero(err)
		}
	}
	ctx = domain.WithCredentialVersion(ctx, rec.CredentialVersion)
	ctx = withAuthorization(ctx, AuthRequest{Scope: rec.Scope, Resource: rec.Resource, RedirectURI: rec.RedirectURI})

	// 撤销唯一真相源：C3 user marker。查询失败一律 503，绝不静默放行。
	if s.revocations == nil {
		return zero(response.NewAPIError(response.CodeStateUnavailable, "revocation store not configured", nil))
	}
	revoked, revokeErr := s.revocations.IsRevoked(ctx, TokenClaims{
		Subject: rec.UserID, TenantID: rec.TenantID,
		SessionID: rec.SessionID, IssuedAt: rec.IssuedAt,
	})
	if revokeErr != nil {
		return zero(response.NewAPIError(response.CodeStateUnavailable,
			"revocation state unavailable",
			map[string]any{"reason": revokeErr.Error(), "kind": "refresh_token"}))
	}
	if revoked {
		return zero(fmt.Errorf("%w: revoked", ErrRefreshInvalid))
	}

	// 重放检测：used 标记意味着该 token 已被轮换过。调用 C3 写 user marker，
	// 该用户所有早于 marker 签发的 refresh token 会在下一轮 Rotate 的读侧被拒，
	// family 级效果由同一真相源自然达成，不再需要本地第二状态。
	if rec.Used {
		if s.revocation != nil && rec.UserID != "" {
			if err := s.revocation.Revoke(ctx, platformcred.Scope{
				TenantID: rec.TenantID, UserID: rec.UserID, Reason: platformcred.ReasonRefreshReplay,
			}); err != nil {
				return zero(err) // 撤销不可用一律 503，不降级放行
			}
		}
		return zero(fmt.Errorf("%w: replay detected", ErrRefreshInvalid))
	}

	// 原 token 位置留下 used 标记：后续重放不再被当成「不存在」。
	used := rec
	used.Used = true
	remaining := time.Until(rec.ExpiresAt)
	if remaining <= 0 {
		return zero(errRefreshTokenNotFound)
	}
	if err := s.cred.Issue(ctx, key, used, remaining); err != nil {
		return zero(err)
	}
	newToken, err = randomToken()
	if err != nil {
		return zero(err)
	}
	// 新 token 是「撤销后重新签发」语义：issuedAt 取当前时间，
	// 早于 marker 签发的旧 token 被读侧拒绝，撤销后新登录的 token 仍可用。
	if err := s.Save(ctx, newToken, rec.UserID, rec.TenantID, rec.ClientID, rec.SessionID,
		rec.PolicyVersion, time.Now().Unix(), remaining); err != nil {
		return zero(err)
	}
	return newToken, rec.UserID, rec.TenantID, rec.ClientID, rec.SessionID, rec.PolicyVersion, rec.CredentialVersion, nil
}

// Revoke 显式撤销单个 token：留下 used 标记，使后续 Rotate 走上重放路径。
func (s *RedisRefreshStore) Revoke(ctx context.Context, token string) error {
	if s == nil || s.cred == nil || token == "" {
		return errors.New("oidc: refresh store not configured or empty token")
	}
	return s.cred.Issue(ctx, refreshTokenKey(token), refreshRecord{
		ExpiresAt: time.Now().Add(DefaultRefreshTTL), Used: true,
	}, DefaultRefreshTTL)
}

var (
	_ RefreshStore     = (*RedisRefreshStore)(nil)
	_ revocationReader = (*RedisRevocationStore)(nil)
	_ revocationReader = (*MemoryRevocationStore)(nil)
)

func (s *RedisRefreshStore) Inspect(ctx context.Context, token string) (AuthRequest, error) {
	inspector, ok := s.cred.(onetime.Inspector)
	if !ok {
		return AuthRequest{}, response.NewAPIError(response.CodeStateUnavailable, "refresh inspection unavailable", nil)
	}
	var rec refreshRecord
	if err := inspector.Inspect(ctx, refreshTokenKey(token), &rec).Resolve(refreshPolicy); err != nil {
		return AuthRequest{}, err
	}
	return AuthRequest{TenantID: rec.TenantID, ClientID: rec.ClientID, Scope: rec.Scope, Resource: rec.Resource, RedirectURI: rec.RedirectURI}, nil
}

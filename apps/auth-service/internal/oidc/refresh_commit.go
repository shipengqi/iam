package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/redis/go-redis/v9"
)

// ResultRecoveryWindow 是同一次刷新在提交确认后允许回取同一组凭据的窗口。
// 它是项目选定值，不是 OAuth 规范强制值。
const ResultRecoveryWindow = 30 * time.Second

var (
	// ErrRefreshConflict 表示不同请求在同一旧 Token 上并发；不终止 family。
	ErrRefreshConflict = errors.New("oidc: concurrent refresh request")
	// ErrRefreshResultExpired 表示同次结果已过回取窗口。
	ErrRefreshResultExpired = errors.New("oidc: refresh result recovery window expired")
	// ErrRefreshSuperseded 表示回取的结果已被后继轮换消费。
	ErrRefreshSuperseded = errors.New("oidc: refresh result superseded")
)

// RefreshFacts 是一次轮换沿用的原认证事实，供提交前签名与回取时重检使用。
type RefreshFacts struct {
	UserID            string      `json:"user_id"`
	TenantID          string      `json:"tenant_id"`
	ClientID          string      `json:"client_id"`
	SessionID         string      `json:"session_id"`
	FamilyID          string      `json:"family_id"`
	PolicyVersion     int64       `json:"policy_version"`
	CredentialVersion int64       `json:"credential_version"`
	Auth              AuthRequest `json:"auth"`
}

type preparedRefresh struct {
	Response        *TokenResponse `json:"response"`
	AccessExpiresAt time.Time      `json:"access_expires_at"`
}

type refreshResult struct {
	RequestID       string          `json:"request_id"`
	Fingerprint     string          `json:"fingerprint"`
	OldTokenDigest  string          `json:"old_token_digest"`
	NewToken        string          `json:"new_token"`
	Facts           RefreshFacts    `json:"facts"`
	Prepared        preparedRefresh `json:"prepared"`
	CommittedAt     time.Time       `json:"committed_at"`
}

type commitOutcome int

const (
	commitOK commitOutcome = iota
	commitNotFound
	commitReplay
	commitConflict
	commitRace
)

// refreshCommitBackend 把「旧 token 未消费 + 同次结果不存在 -> 一次性提交」
// 做成后端原子的两个实现（Redis Lua / 进程内 mutex）。领域层只看到结果状态。
type refreshCommitBackend interface {
	Begin(ctx context.Context, key, requestID string, ttl time.Duration) (bool, string, error)
	End(ctx context.Context, key, requestID string) error
	Get(ctx context.Context, key string) (string, bool, error)
	// Seed 把调用方已读取的旧记录补入进程内快照；Redis 后端已有该 key，无需写入。
	Seed(ctx context.Context, key, value string, ttl time.Duration) error
	Commit(ctx context.Context, oldKey, oldValue, newKey, newValue, resultKey, resultValue, inflightKey, requestID string, oldTTL, resultTTL time.Duration) (commitOutcome, error)
}

// ---------- 进程内实现（测试/内存 store） ----------

type commitEntry struct {
	value string
	exp   time.Time
}

type memoryCommitBackend struct {
	mu     sync.Mutex
	data   map[string]commitEntry
	writer func(context.Context, string, string, time.Duration) error
}

func newMemoryCommitBackend() *memoryCommitBackend {
	return &memoryCommitBackend{data: map[string]commitEntry{}}
}

// newMemoryCommitBackendWithWriter 让进程内提交同步写回 onetime 存储，
// 使 Inspect/Rotate 与 Redis 后端看到同一份记录。
func newMemoryCommitBackendWithWriter(cred onetime.Credential) *memoryCommitBackend {
	b := newMemoryCommitBackend()
	b.writer = func(ctx context.Context, key, value string, ttl time.Duration) error {
		return cred.Issue(ctx, key, json.RawMessage(value), ttl)
	}
	return b
}

func (b *memoryCommitBackend) live(key string, now time.Time) (string, bool) {
	e, ok := b.data[key]
	if !ok || !now.Before(e.exp) {
		delete(b.data, key)
		return "", false
	}
	return e.value, true
}

func (b *memoryCommitBackend) Begin(_ context.Context, key, requestID string, ttl time.Duration) (bool, string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if existing, ok := b.live(key, time.Now()); ok {
		return existing == requestID, existing, nil
	}
	b.data[key] = commitEntry{value: requestID, exp: time.Now().Add(ttl)}
	return true, requestID, nil
}

func (b *memoryCommitBackend) End(_ context.Context, key, requestID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if existing, ok := b.live(key, time.Now()); ok && existing == requestID {
		delete(b.data, key)
	}
	return nil
}

func (b *memoryCommitBackend) Seed(_ context.Context, key, value string, ttl time.Duration) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.live(key, time.Now()); !ok {
		b.data[key] = commitEntry{value: value, exp: time.Now().Add(ttl)}
	}
	return nil
}

func (b *memoryCommitBackend) Get(_ context.Context, key string) (string, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	value, found := b.live(key, time.Now())
	return value, found, nil
}

func (b *memoryCommitBackend) Commit(ctx context.Context, oldKey, oldValue, newKey, newValue, resultKey, resultValue, inflightKey, requestID string, oldTTL, resultTTL time.Duration) (commitOutcome, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	raw, found := b.live(oldKey, now)
	if !found {
		return commitNotFound, nil
	}
	var rec refreshRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return commitConflict, err
	}
	if rec.Used || rec.Revoked {
		return commitReplay, nil
	}
	if _, exists := b.live(resultKey, now); exists {
		return commitRace, nil
	}
	if b.writer != nil {
		if err := b.writer(ctx, oldKey, oldValue, oldTTL); err != nil {
			return commitConflict, err
		}
		if err := b.writer(ctx, newKey, newValue, oldTTL); err != nil {
			return commitConflict, err
		}
	}
	b.data[oldKey] = commitEntry{value: oldValue, exp: now.Add(oldTTL)}
	b.data[newKey] = commitEntry{value: newValue, exp: now.Add(oldTTL)}
	b.data[resultKey] = commitEntry{value: resultValue, exp: now.Add(resultTTL)}
	if existing, ok := b.live(inflightKey, now); ok && existing == requestID {
		delete(b.data, inflightKey)
	}
	return commitOK, nil
}

var _ refreshCommitBackend = (*memoryCommitBackend)(nil)

// ---------- Redis 实现（生产，多副本共享） ----------

type redisCommitBackend struct{ rdb *redis.Client }

func NewRedisCommitBackend(rdb *redis.Client) *redisCommitBackend {
	return &redisCommitBackend{rdb: rdb}
}

func (b *redisCommitBackend) Begin(ctx context.Context, key, requestID string, ttl time.Duration) (bool, string, error) {
	if b == nil || b.rdb == nil {
		return false, "", ErrRevocationUnavailable
	}
	ok, err := b.rdb.SetNX(ctx, key, requestID, ttl).Result()
	if err != nil {
		return false, "", err
	}
	if ok {
		return true, requestID, nil
	}
	existing, err := b.rdb.Get(ctx, key).Result()
	if errors.Is(err, redis.Nil) {
		return false, "", nil // 刚过期，调用方重试即可
	}
	return false, existing, err
}

func (b *redisCommitBackend) End(ctx context.Context, key, requestID string) error {
	if b == nil || b.rdb == nil {
		return ErrRevocationUnavailable
	}
	// 只删除属于本请求的 inflight，避免清掉另一个请求的并发标记。
	return b.rdb.Eval(ctx, `
if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end
return 0`, []string{key}, requestID).Err()
}

func (b *redisCommitBackend) Seed(context.Context, string, string, time.Duration) error { return nil }

func (b *redisCommitBackend) Get(ctx context.Context, key string) (string, bool, error) {
	if b == nil || b.rdb == nil {
		return "", false, ErrRevocationUnavailable
	}
	raw, err := b.rdb.Get(ctx, key).Result()
	if errors.Is(err, redis.Nil) {
		return "", false, nil
	}
	return raw, err == nil, err
}

func (b *redisCommitBackend) Commit(ctx context.Context, oldKey, oldValue, newKey, newValue, resultKey, resultValue, inflightKey, requestID string, oldTTL, resultTTL time.Duration) (commitOutcome, error) {
	if b == nil || b.rdb == nil {
		return commitConflict, ErrRevocationUnavailable
	}
	// 0=提交成功 1=旧 token 不存在 2=已消费 3=并发 4=同次结果已存在 5=数据损坏
	outcome, err := b.rdb.Eval(ctx, `
local raw = redis.call('GET', KEYS[1])
if not raw then return 1 end
local ok, rec = pcall(cjson.decode, raw)
if not ok then return 5 end
if rec.used == true or rec.revoked == true then return 2 end
if redis.call('EXISTS', KEYS[3]) == 1 then return 4 end
redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2])
redis.call('SET', KEYS[2], ARGV[3], 'PX', ARGV[4])
redis.call('SET', KEYS[3], ARGV[5], 'PX', ARGV[6])
if redis.call('GET', KEYS[4]) == ARGV[7] then redis.call('DEL', KEYS[4]) end
return 0`,
		[]string{oldKey, newKey, resultKey, inflightKey},
		oldValue, oldTTL.Milliseconds(), newValue, oldTTL.Milliseconds(),
		resultValue, resultTTL.Milliseconds(), requestID).Int64()
	if err != nil {
		return commitConflict, err
	}
	switch outcome {
	case 0:
		return commitOK, nil
	case 1:
		return commitNotFound, nil
	case 2:
		return commitReplay, nil
	case 3:
		return commitConflict, nil
	case 4:
		return commitRace, nil
	default:
		return commitConflict, errors.New("oidc: corrupt refresh record at commit")
	}
}

var _ refreshCommitBackend = (*redisCommitBackend)(nil)

// ---------- 领域层提交编排 ----------

func refreshResultKey(clientID, oldTokenDigest, requestID, fingerprint string) string {
	seed := strings.Join([]string{clientID, oldTokenDigest, requestID, fingerprint}, "|")
	return "iam:oidc:refresh-result:" + onetime.Digest(seed)
}

func refreshInflightKey(oldTokenDigest string) string { return "iam:oidc:refresh-inflight:" + oldTokenDigest }

// RefreshFingerprint 把同一次 Token 请求的参数规范化为稳定指纹。
// request_id 本身不参与指纹，其余参数（含 refresh_token）缺一不可；
// 相同 ID 搭配不同参数不能取得旧结果。
func RefreshFingerprint(values url.Values) string {
	keys := make([]string, 0, len(values))
	for key := range values {
		if key != "request_id" {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	var builder strings.Builder
	for _, key := range keys {
		builder.WriteString(key)
		builder.WriteByte('=')
		builder.WriteString(values.Get(key))
		builder.WriteByte('|')
	}
	return onetime.Digest(builder.String())
}

// SetCommitBackend 注入提交后端；生产必须由 main 注入 Redis 实现。
func (s *RedisRefreshStore) SetCommitBackend(b refreshCommitBackend) { s.commit = b }

func (s *RedisRefreshStore) revalidateResult(ctx context.Context, result refreshResult) error {
	if s.credentialChecker != nil {
		if err := s.credentialChecker.Check(ctx, result.Facts.TenantID, result.Facts.UserID, result.Facts.CredentialVersion); err != nil {
			if errors.Is(err, credentialstate.ErrInvalid) {
				return ErrRefreshInvalid
			}
			return err
		}
	}
	if s.revocations == nil {
		return response.NewAPIError(response.CodeStateUnavailable, "revocation store not configured", nil)
	}
	revoked, err := s.revocations.IsRevoked(ctx, TokenClaims{
		Subject: result.Facts.UserID, TenantID: result.Facts.TenantID,
		SessionID: result.Facts.SessionID, FamilyID: result.Facts.FamilyID,
		IssuedAt: result.Facts.Auth.AuthTime.Unix(),
	})
	if err != nil {
		return response.NewAPIError(response.CodeStateUnavailable, "revocation state unavailable", nil)
	}
	if revoked {
		return ErrRefreshInvalid
	}
	// 已提交的结果若已被后继轮换消费，不能把历史凭据重新交付。
	newRec, err := s.inspectRecord(ctx, result.NewToken)
	if err != nil {
		if errors.Is(err, errRefreshTokenNotFound) {
			return ErrRefreshSuperseded
		}
		return err
	}
	if newRec.Used || newRec.Revoked || newRec.FamilyID != result.Facts.FamilyID {
		return ErrRefreshSuperseded
	}
	return nil
}

func remainingExpiresIn(responseValue *TokenResponse, at time.Time) *TokenResponse {
	if responseValue == nil {
		return nil
	}
	copyValue := *responseValue
	left := int(time.Until(at).Seconds())
	if left < 0 {
		left = 0
	}
	copyValue.ExpiresIn = left
	return &copyValue
}

// Commit 实现「先准备、后条件提交、可回取」的刷新状态机。
// token 始终是必填的当前 Refresh Token；requestID/fingerprint 为空时退化为
// 普通一次性轮换，不承诺同次结果回取。
func (s *RedisRefreshStore) Commit(ctx context.Context, token, clientID, requestID, fingerprint string,
	prepare func(newToken string, facts RefreshFacts) (*TokenResponse, time.Time, error)) (*TokenResponse, error) {

	fail := func(err error) (*TokenResponse, error) { return nil, err }
	if s == nil || s.cred == nil || token == "" {
		return fail(response.NewAPIError(response.CodeStateUnavailable, "refresh store not configured", nil))
	}
	if prepare == nil {
		return fail(errors.New("oidc: refresh prepare callback required"))
	}
	if s.commit == nil {
		s.commit = newMemoryCommitBackend()
	}
	if requestID == "" {
		generated, err := randomToken()
		if err != nil {
			return fail(err)
		}
		requestID = generated
	}
	oldDigest := onetime.Digest(token)
	resultKey := refreshResultKey(clientID, oldDigest, requestID, fingerprint)
	inflightKey := refreshInflightKey(oldDigest)

	// 已提交但响应丢失：同 ID + 同参数在窗口内回取同一组凭据。
	if raw, found, err := s.commit.Get(ctx, resultKey); err != nil {
		return fail(response.NewAPIError(response.CodeStateUnavailable, "refresh result state unavailable", nil))
	} else if found {
		var result refreshResult
		if err := json.Unmarshal([]byte(raw), &result); err != nil {
			return fail(response.NewAPIError(response.CodeStateUnavailable, "refresh result corrupt", nil))
		}
		if result.RequestID != requestID || result.Fingerprint != fingerprint || result.OldTokenDigest != oldDigest {
			return fail(ProtocolError("invalid_grant", "refresh request binding mismatch"))
		}
		if time.Now().After(result.CommittedAt.Add(ResultRecoveryWindow)) {
			return fail(ErrRefreshResultExpired)
		}
		if err := s.revalidateResult(ctx, result); err != nil {
			return fail(err)
		}
		return remainingExpiresIn(result.Prepared.Response, result.Prepared.AccessExpiresAt), nil
	}

	rec, err := s.inspectRecord(ctx, token)
	if err != nil {
		return fail(err)
	}
	if rec.ExpiresAt.IsZero() || time.Now().After(rec.ExpiresAt) {
		return fail(errRefreshTokenNotFound)
	}
	if rec.Revoked {
		return fail(fmt.Errorf("%w: explicitly revoked", ErrRefreshInvalid))
	}
	if s.credentialChecker != nil {
		if err := s.credentialChecker.Check(ctx, rec.TenantID, rec.UserID, rec.CredentialVersion); err != nil {
			if errors.Is(err, credentialstate.ErrInvalid) {
				return fail(ErrRefreshInvalid)
			}
			return fail(err)
		}
	}
	if s.revocations == nil {
		return fail(response.NewAPIError(response.CodeStateUnavailable, "revocation store not configured", nil))
	}
	revoked, err := s.revocations.IsRevoked(ctx, TokenClaims{
		Subject: rec.UserID, TenantID: rec.TenantID,
		SessionID: rec.SessionID, FamilyID: rec.FamilyID, IssuedAt: rec.IssuedAt,
	})
	if err != nil {
		return fail(response.NewAPIError(response.CodeStateUnavailable, "revocation state unavailable", nil))
	}
	if revoked {
		return fail(fmt.Errorf("%w: revoked", ErrRefreshInvalid))
	}
	if rec.Used {
		if rec.RequestID == requestID && rec.Fingerprint == fingerprint && requestID != "" {
			if _, found, _ := s.commit.Get(ctx, resultKey); found {
				// 极端竞态：结果刚写入后旧记录被看到，直接按回取处理。
				return s.Commit(ctx, token, clientID, requestID, fingerprint, prepare)
			}
			return fail(ErrRefreshResultExpired)
		}
		if s.revocation != nil && rec.FamilyID != "" {
			revokeErr := s.revocation.Revoke(ctx, ScopeForFamilyReplay(rec.TenantID, rec.UserID, rec.FamilyID))
			if revokeErr != nil {
				return fail(revokeErr)
			}
		}
		return fail(fmt.Errorf("%w: replay detected", ErrRefreshInvalid))
	}

	acquired, existing, err := s.commit.Begin(ctx, inflightKey, requestID, ResultRecoveryWindow)
	if err != nil {
		return fail(response.NewAPIError(response.CodeStateUnavailable, "refresh commit state unavailable", nil))
	}
	if !acquired {
		if existing == requestID {
			// 同一次请求并发到达且尚无结果：让后到者短暂重试提交状态。
			if raw, found, _ := s.commit.Get(ctx, resultKey); found {
				var result refreshResult
				if json.Unmarshal([]byte(raw), &result) == nil && result.RequestID == requestID && result.Fingerprint == fingerprint {
					if err := s.revalidateResult(ctx, result); err != nil {
						return fail(err)
					}
					return remainingExpiresIn(result.Prepared.Response, result.Prepared.AccessExpiresAt), nil
				}
			}
		}
		return fail(ErrRefreshConflict)
	}

	// 准备阶段：生成候选凭据并签名；任何失败都不消费旧 token。
	newToken, err := randomToken()
	if err != nil {
		_ = s.commit.End(ctx, inflightKey, requestID)
		return fail(err)
	}
	facts := RefreshFacts{
		UserID: rec.UserID, TenantID: rec.TenantID, ClientID: rec.ClientID,
		SessionID: rec.SessionID, FamilyID: rec.FamilyID,
		PolicyVersion: rec.PolicyVersion, CredentialVersion: rec.CredentialVersion,
		Auth: AuthRequest{Scope: rec.Scope, Resource: rec.Resource, RedirectURI: rec.RedirectURI,
			Methods: rec.Methods, AuthTime: rec.AuthTime},
	}
	prepared, accessExpiry, err := prepare(newToken, facts)
	if err != nil || prepared == nil {
		_ = s.commit.End(ctx, inflightKey, requestID)
		if err != nil {
			return fail(err)
		}
		return fail(response.NewAPIError(response.CodeStateUnavailable, "refresh token preparation failed", nil))
	}

	remaining := time.Until(rec.ExpiresAt)
	if remaining <= 0 {
		_ = s.commit.End(ctx, inflightKey, requestID)
		return fail(errRefreshTokenNotFound)
	}
	originalBytes, err := json.Marshal(rec)
	if err != nil {
		_ = s.commit.End(ctx, inflightKey, requestID)
		return fail(err)
	}
	used := rec
	used.Used = true
	used.UsedAt = time.Now().UTC()
	used.RequestID = requestID
	used.Fingerprint = fingerprint
	usedBytes, err := json.Marshal(used)
	if err != nil {
		_ = s.commit.End(ctx, inflightKey, requestID)
		return fail(err)
	}
	next := rec
	next.Used = false
	next.Revoked = false
	next.RequestID = ""
	next.Fingerprint = ""
	next.IssuedAt = time.Now().Unix()
	next.ExpiresAt = rec.ExpiresAt
	nextBytes, err := json.Marshal(next)
	if err != nil {
		_ = s.commit.End(ctx, inflightKey, requestID)
		return fail(err)
	}
	result := refreshResult{
		RequestID: requestID, Fingerprint: fingerprint, OldTokenDigest: oldDigest,
		NewToken: newToken, Facts: facts,
		Prepared: preparedRefresh{Response: prepared, AccessExpiresAt: accessExpiry},
		CommittedAt: time.Now().UTC(),
	}
	resultBytes, err := json.Marshal(result)
	if err != nil {
		_ = s.commit.End(ctx, inflightKey, requestID)
		return fail(err)
	}

	if err := s.commit.Seed(ctx, refreshTokenKey(token), string(originalBytes), remaining); err != nil {
		_ = s.commit.End(ctx, inflightKey, requestID)
		return fail(response.NewAPIError(response.CodeStateUnavailable, "refresh commit state unavailable", nil))
	}
	outcome, err := s.commit.Commit(ctx, refreshTokenKey(token), string(usedBytes),
		refreshTokenKey(newToken), string(nextBytes), resultKey, string(resultBytes),
		inflightKey, requestID, remaining, ResultRecoveryWindow)
	if err != nil {
		_ = s.commit.End(ctx, inflightKey, requestID)
		return fail(response.NewAPIError(response.CodeStateUnavailable, "refresh commit failed", nil))
	}
	switch outcome {
	case commitOK:
		return remainingExpiresIn(prepared, accessExpiry), nil
	case commitRace:
		// 同一请求已被另一副本提交：回到开头回取，不再次轮换。
		return s.Commit(ctx, token, clientID, requestID, fingerprint, prepare)
	case commitNotFound, commitReplay, commitConflict:
		_ = s.commit.End(ctx, inflightKey, requestID)
		if outcome == commitReplay && rec.FamilyID != "" && s.revocation != nil {
			if revokeErr := s.revocation.Revoke(ctx, ScopeForFamilyReplay(rec.TenantID, rec.UserID, rec.FamilyID)); revokeErr != nil {
				return fail(revokeErr)
			}
		}
		if outcome == commitConflict {
			return fail(ErrRefreshConflict)
		}
		return fail(fmt.Errorf("%w: replay detected", ErrRefreshInvalid))
	default:
		return fail(response.NewAPIError(response.CodeStateUnavailable, "refresh commit unavailable", nil))
	}
}

// ScopeForFamilyReplay 把重放范围限制在当前 family；主体只用于归属审计。
func ScopeForFamilyReplay(tenantID, userID, familyID string) platformcred.Scope {
	return platformcred.Scope{TenantID: tenantID, UserID: userID, FamilyID: familyID,
		Target: platformcred.TargetFamily, Reason: platformcred.ReasonRefreshReplay}
}

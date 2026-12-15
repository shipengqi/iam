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

	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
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
	RequestID      string          `json:"request_id"`
	Fingerprint    string          `json:"fingerprint"`
	OldTokenDigest string          `json:"old_token_digest"`
	NewToken       string          `json:"new_token"`
	Facts          RefreshFacts    `json:"facts"`
	Prepared       preparedRefresh `json:"prepared"`
	CommittedAt    time.Time       `json:"committed_at"`
}

type commitOutcome int

const (
	commitOK commitOutcome = iota
	commitNotFound
	commitReplay
	commitConflict
	commitRace
)

// leaseOutcome 是两种存储后端必须给出的同一种原子抢占结果。
// 同一次请求重复抢占不再伪装成「获取成功」，避免出现两条签名分支。
type leaseOutcome int

const (
	leaseAcquired leaseOutcome = iota
	leaseSameOperation
	leaseDifferentOperation
	leaseExpired
)

// refreshBinding 是一次 Refresh Operation 的不可变身份。
// key、编码、lease 都是后端私有细节，不出现在这个结构上。
type refreshBinding struct {
	Token       string
	ClientID    string
	RequestID   string
	Fingerprint string
}

func (b refreshBinding) digest() string { return onetime.Digest(b.Token) }

func refreshResultKey(b refreshBinding) string {
	seed := strings.Join([]string{b.ClientID, b.digest(), b.RequestID, b.Fingerprint}, "|")
	return "iam:oidc:refresh-result:" + onetime.Digest(seed)
}

func refreshInflightKey(b refreshBinding) string {
	return "iam:oidc:refresh-inflight:" + b.digest()
}

// refreshCommitInput 是条件提交的语义输入；后端负责编码与写入顺序。
type refreshCommitInput struct {
	NewToken  string
	Used      refreshRecord
	Next      refreshRecord
	Result    refreshResult
	OldTTL    time.Duration
	ResultTTL time.Duration
}

// refreshCommitState 是 Refresh Operation 的内部 seam：
// 原子抢占、结果回取、旧记录补写和条件提交都在实现内部完成。
// 领域层只看到记录、状态和错误，不再接触 key、编码或 lease。
type refreshCommitState interface {
	Acquire(ctx context.Context, binding refreshBinding, ttl time.Duration) (leaseOutcome, error)
	Release(ctx context.Context, binding refreshBinding) error
	Result(ctx context.Context, binding refreshBinding) (refreshResult, bool, error)
	Seed(ctx context.Context, binding refreshBinding, old refreshRecord, ttl time.Duration) error
	Commit(ctx context.Context, binding refreshBinding, input refreshCommitInput) (commitOutcome, error)
}

// ---------- 进程内实现（测试/内存 store） ----------

type commitEntry struct {
	value string
	exp   time.Time
}

type memoryCommitBackend struct {
	mu        sync.Mutex
	data      map[string]commitEntry
	writer    func(context.Context, string, string, time.Duration) error
	writeHook func(string) error // 测试注入第二次写入失败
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

func (b *memoryCommitBackend) write(ctx context.Context, key, value string, ttl time.Duration) error {
	if b.writeHook != nil {
		if err := b.writeHook(key); err != nil {
			return err
		}
	}
	if b.writer != nil {
		return b.writer(ctx, key, value, ttl)
	}
	return nil
}

func (b *memoryCommitBackend) Acquire(_ context.Context, binding refreshBinding, ttl time.Duration) (leaseOutcome, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	key := refreshInflightKey(binding)
	now := time.Now()
	if existing, ok := b.live(key, now); ok {
		if existing == binding.RequestID {
			return leaseSameOperation, nil
		}
		return leaseDifferentOperation, nil
	}
	b.data[key] = commitEntry{value: binding.RequestID, exp: now.Add(ttl)}
	return leaseAcquired, nil
}

func (b *memoryCommitBackend) Release(_ context.Context, binding refreshBinding) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	key := refreshInflightKey(binding)
	if existing, ok := b.live(key, time.Now()); ok && existing == binding.RequestID {
		delete(b.data, key)
	}
	return nil
}

func (b *memoryCommitBackend) Result(_ context.Context, binding refreshBinding) (refreshResult, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	raw, found := b.live(refreshResultKey(binding), time.Now())
	if !found {
		return refreshResult{}, false, nil
	}
	var result refreshResult
	if err := json.Unmarshal([]byte(raw), &result); err != nil {
		return refreshResult{}, false, err
	}
	return result, true, nil
}

func (b *memoryCommitBackend) Seed(_ context.Context, binding refreshBinding, old refreshRecord, ttl time.Duration) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	key := refreshTokenKey(binding.Token)
	if _, ok := b.live(key, time.Now()); ok {
		return nil
	}
	raw, err := json.Marshal(old)
	if err != nil {
		return err
	}
	b.data[key] = commitEntry{value: string(raw), exp: time.Now().Add(ttl)}
	return nil
}

func (b *memoryCommitBackend) Commit(ctx context.Context, binding refreshBinding, input refreshCommitInput) (commitOutcome, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	oldKey := refreshTokenKey(binding.Token)
	newKey := refreshTokenKey(input.NewToken)
	resultKey := refreshResultKey(binding)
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
	usedBytes, err := json.Marshal(input.Used)
	if err != nil {
		return commitConflict, err
	}
	nextBytes, err := json.Marshal(input.Next)
	if err != nil {
		return commitConflict, err
	}
	resultBytes, err := json.Marshal(input.Result)
	if err != nil {
		return commitConflict, err
	}
	// 两次写入在 writer 上不是原子的：第二次失败时恢复旧记录，
	// 使调用方看到的是「没有发生提交」，而不是半个轮换。
	if err := b.write(ctx, oldKey, string(usedBytes), input.OldTTL); err != nil {
		return commitConflict, err
	}
	if err := b.write(ctx, newKey, string(nextBytes), input.OldTTL); err != nil {
		if restoreErr := b.write(ctx, oldKey, raw, input.OldTTL); restoreErr != nil {
			return commitConflict, fmt.Errorf("%w (rollback failed: %v)", err, restoreErr)
		}
		return commitConflict, err
	}
	b.data[oldKey] = commitEntry{value: string(usedBytes), exp: now.Add(input.OldTTL)}
	b.data[newKey] = commitEntry{value: string(nextBytes), exp: now.Add(input.OldTTL)}
	b.data[resultKey] = commitEntry{value: string(resultBytes), exp: now.Add(input.ResultTTL)}
	if existing, ok := b.live(refreshInflightKey(binding), now); ok && existing == binding.RequestID {
		delete(b.data, refreshInflightKey(binding))
	}
	return commitOK, nil
}

var _ refreshCommitState = (*memoryCommitBackend)(nil)

// ---------- Redis 实现（生产，多副本共享） ----------

// releaseInflightSource 只删除属于本请求的 inflight，避免清掉另一个请求的并发标记。
const releaseInflightSource = `
if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end
return 0`

// commitSource 是条件提交的唯一原子实现。
// 0=提交成功 1=旧 token 不存在 2=已消费 3=并发 4=同次结果已存在 5=数据损坏
const commitSource = `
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
return 0`

// 两个脚本都走 NewScript：脚本只随进程加载一次，之后是 EVALSHA，
// 不必每次轮换都把整段 Lua 源码传给 Redis。
var (
	releaseInflightScript = redis.NewScript(releaseInflightSource)
	commitScript          = redis.NewScript(commitSource)
)

type redisCommitBackend struct{ rdb *redis.Client }

func NewRedisCommitBackend(rdb *redis.Client) *redisCommitBackend {
	return &redisCommitBackend{rdb: rdb}
}

func (b *redisCommitBackend) unavailable() error {
	if b == nil || b.rdb == nil {
		return ErrRevocationUnavailable
	}
	return nil
}

func (b *redisCommitBackend) Acquire(ctx context.Context, binding refreshBinding, ttl time.Duration) (leaseOutcome, error) {
	if err := b.unavailable(); err != nil {
		return leaseDifferentOperation, err
	}
	key := refreshInflightKey(binding)
	ok, err := b.rdb.SetNX(ctx, key, binding.RequestID, ttl).Result()
	if err != nil {
		return leaseDifferentOperation, err
	}
	if ok {
		return leaseAcquired, nil
	}
	existing, err := b.rdb.Get(ctx, key).Result()
	if errors.Is(err, redis.Nil) {
		return leaseExpired, nil // 刚过期，调用方重试即可
	}
	if err != nil {
		return leaseDifferentOperation, err
	}
	if existing == binding.RequestID {
		return leaseSameOperation, nil
	}
	return leaseDifferentOperation, nil
}

func (b *redisCommitBackend) Release(ctx context.Context, binding refreshBinding) error {
	if err := b.unavailable(); err != nil {
		return err
	}
	// 只删除属于本请求的 inflight，避免清掉另一个请求的并发标记。
	return releaseInflightScript.Run(ctx, b.rdb, []string{refreshInflightKey(binding)}, binding.RequestID).Err()
}

func (b *redisCommitBackend) Result(ctx context.Context, binding refreshBinding) (refreshResult, bool, error) {
	if err := b.unavailable(); err != nil {
		return refreshResult{}, false, err
	}
	raw, err := b.rdb.Get(ctx, refreshResultKey(binding)).Result()
	if errors.Is(err, redis.Nil) {
		return refreshResult{}, false, nil
	}
	if err != nil {
		return refreshResult{}, false, err
	}
	var result refreshResult
	if err := json.Unmarshal([]byte(raw), &result); err != nil {
		return refreshResult{}, false, err
	}
	return result, true, nil
}

func (b *redisCommitBackend) Seed(context.Context, refreshBinding, refreshRecord, time.Duration) error {
	return nil // Redis 后端已有该 key，无需写入快照
}

func (b *redisCommitBackend) Commit(ctx context.Context, binding refreshBinding, input refreshCommitInput) (commitOutcome, error) {
	if err := b.unavailable(); err != nil {
		return commitConflict, err
	}
	usedBytes, err := json.Marshal(input.Used)
	if err != nil {
		return commitConflict, err
	}
	nextBytes, err := json.Marshal(input.Next)
	if err != nil {
		return commitConflict, err
	}
	resultBytes, err := json.Marshal(input.Result)
	if err != nil {
		return commitConflict, err
	}
	// 0=提交成功 1=旧 token 不存在 2=已消费 3=并发 4=同次结果已存在 5=数据损坏
	outcome, err := commitScript.Run(ctx, b.rdb,
		[]string{refreshTokenKey(binding.Token), refreshTokenKey(input.NewToken), refreshResultKey(binding), refreshInflightKey(binding)},
		string(usedBytes), input.OldTTL.Milliseconds(), string(nextBytes), input.OldTTL.Milliseconds(),
		string(resultBytes), input.ResultTTL.Milliseconds(), binding.RequestID).Int64()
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

var _ refreshCommitState = (*redisCommitBackend)(nil)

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

// refreshGrantFacts 从持久化的 refresh 记录还原原授权绑定。
// 所有 refresh 决策都必须经过这里，避免某个调用点漏掉受众而回落到部署级默认值。
func refreshGrantFacts(rec refreshRecord) credentialgate.Facts {
	return credentialgate.Facts{
		TenantID: rec.TenantID, UserID: rec.UserID, ClientID: rec.ClientID,
		SessionID: rec.SessionID, FamilyID: rec.FamilyID,
		Scope: rec.Scope, Audience: rec.Resource, Grant: "authorization_code",
		CredentialVersion: rec.CredentialVersion, IssuedAt: rec.IssuedAt,
	}
}

func refreshGateFacts(facts RefreshFacts) credentialgate.Facts {
	return credentialgate.Facts{
		TenantID: facts.TenantID, UserID: facts.UserID, ClientID: facts.ClientID,
		SessionID: facts.SessionID, FamilyID: facts.FamilyID,
		Scope: facts.Auth.Scope, Audience: facts.Auth.Resource, Grant: "authorization_code",
		CredentialVersion: facts.CredentialVersion, IssuedAt: facts.Auth.AuthTime.Unix(),
	}
}

// ScopeForFamilyReplay 把重放范围限制在当前 family；主体只用于归属审计。
func ScopeForFamilyReplay(tenantID, userID, familyID string) platformcred.Scope {
	return platformcred.Scope{TenantID: tenantID, UserID: userID, FamilyID: familyID,
		Target: platformcred.TargetFamily, Reason: platformcred.ReasonRefreshReplay}
}

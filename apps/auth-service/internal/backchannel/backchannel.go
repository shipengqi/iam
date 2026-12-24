// Package backchannel implements registered OIDC Back-Channel Logout delivery.
// Notifications are durable in Redis, signed with the OP signing key, retried
// with backoff and identified by a stable jti so an RP can deduplicate them.
// Delivery is a notification, never the authoritative local revocation.
package backchannel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/packages/go/platform/netguard"
	"github.com/redis/go-redis/v9"
)

const (
	pendingKey = "iam:bc:pending"
	activeKey  = "iam:bc:active"
	deadKey    = "iam:bc:dead"
	statusKey  = "iam:bc:job:"
	retention  = 8 * 24 * time.Hour

	// claimBatch 限制单轮认领的作业数。认领后每个作业都被租约锁定 Lease
	// （默认 30s），而单个投递最多占用 5s；串行投递必须满足
	// claimBatch × 投递超时 < Lease，否则租约先到期，同一作业会被另一个
	// 副本重复投递（AUTH-29）。
	claimBatch = 5
)

// Job 是投递到 RP 的最小持久化事实，不包含凭据以外的敏感资料。
type Job struct {
	JTI       string `json:"jti"`
	TenantID  string `json:"tenant_id"`
	ClientID  string `json:"client_id"`
	URI       string `json:"uri"`
	Subject   string `json:"subject"`
	SessionID string `json:"session_id,omitempty"`
	Token     string `json:"token"`
	Attempts  int    `json:"attempts"`
	Status    string `json:"status"`
	LastError string `json:"last_error,omitempty"`
	NextAt    int64  `json:"next_at"`
}

type Status struct {
	Status    string `json:"status"`
	Attempts  int    `json:"attempts"`
	LastError string `json:"last_error,omitempty"`
	UpdatedAt int64  `json:"updated_at"`
}

type Notifier struct {
	rdb       *redis.Client
	signer    *oidc.KeyManager
	client    *http.Client
	mu        sync.Mutex
	started   bool
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	BaseDelay time.Duration
	MaxRetry  int
	Poll      time.Duration
	Lease     time.Duration
}

func New(rdb *redis.Client, signer *oidc.KeyManager) *Notifier {
	if rdb == nil || signer == nil {
		panic("backchannel: redis client and signer are required")
	}
	return &Notifier{
		rdb: rdb, signer: signer,
		// 拨号期 SSRF 防护：禁止代理、禁止重定向，且只允许连接可路由公网单播地址。
		client:    netguard.NewPublicHTTPClient(5 * time.Second),
		BaseDelay: time.Second, MaxRetry: 5, Poll: 250 * time.Millisecond, Lease: 30 * time.Second,
	}
}

// SetHTTPClient 允许测试在本地 httptest.Server 上注入客户端；生产构造始终走 netguard 公网校验。
func (n *Notifier) SetHTTPClient(client *http.Client) {
	if client == nil {
		return
	}
	n.mu.Lock()
	n.client = client
	n.mu.Unlock()
}

// jti 只由稳定事实派生：同一会话对同一客户端的重复登出不会生成新事件，
// RP 的本地会话删除因此可以幂等。不同会话/客户端仍是独立事件。
func eventJTI(tenantID, clientID, sessionID, subject string) string {
	sum := sha256.Sum256([]byte(tenantID + "\x00" + clientID + "\x00" + sessionID + "\x00" + subject + "\x00backchannel-logout"))
	return hex.EncodeToString(sum[:])
}

// ARGV: 1=score 2=status JSON 3=作业 JSON 4=状态键保留秒数。
// 状态键必须带 TTL：它只用于去重与查询，事件本身在有序集合里。
var enqueueScript = redis.NewScript(`
if redis.call('SET', KEYS[2], ARGV[2], 'NX', 'EX', ARGV[4]) then
  redis.call('ZADD', KEYS[1], ARGV[1], ARGV[3])
  return 1
end
return 0
`)

var claimScript = redis.NewScript(`
local now = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local lease = tonumber(ARGV[3])
local expired = redis.call('ZRANGEBYSCORE', KEYS[2], '-inf', now)
for _, item in ipairs(expired) do
  redis.call('ZREM', KEYS[2], item)
  redis.call('ZADD', KEYS[1], now, item)
end
local due = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', now, 'LIMIT', 0, limit)
for _, item in ipairs(due) do
  redis.call('ZREM', KEYS[1], item)
  redis.call('ZADD', KEYS[2], now + lease, item)
end
return due
`)

// ARGV: 1=claim 返回的成员（用于从 active 摘除）2=结果 3=下次时间 4=带最新
// 尝试次数的成员 5=死信修剪水位。回写必须用 ARGV[4] 而不是 ARGV[1]：ARGV[1]
// 是入队时 Attempts=0 的原始 JSON，写回它会让重试永远停留在第一次。
var finishScript = redis.NewScript(`
redis.call('ZREM', KEYS[2], ARGV[1])
if ARGV[2] == 'delivered' then
  return 1
elseif ARGV[2] == 'failed' then
  redis.call('ZADD', KEYS[3], ARGV[3], ARGV[4])
  redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', ARGV[5])
else
  redis.call('ZADD', KEYS[1], ARGV[3], ARGV[4])
end
return 1
`)

// NotifySessionLogout signs and enqueues one notification per registered RP.
// A client that requires a sid is skipped when the session cannot be proven.
func (n *Notifier) NotifySessionLogout(ctx context.Context, tenantID, userID, sessionID string, clients []*oidc.Client) error {
	var firstErr error
	now := time.Now().Unix()
	for _, client := range clients {
		if (oidc.ClientEligibility{
			Client: client, TargetTenant: tenantID,
			NeedLogoutURI: true, NeedSessionID: true, SessionID: sessionID,
		}).Decide() != oidc.ClientEligible {
			continue
		}
		jti := eventJTI(tenantID, client.ClientID, sessionID, userID)
		token, err := n.signer.SignLogoutToken(oidc.LogoutTokenClaims{
			Issuer: n.signer.IssuerForTenant(tenantID), Subject: userID, ClientID: client.ClientID,
			SessionID: sessionID, JTI: jti, TenantID: tenantID,
		}, 5*time.Minute)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("sign logout token: %w", err)
			}
			continue
		}
		job := Job{JTI: jti, TenantID: tenantID, ClientID: client.ClientID, URI: client.BackChannelLogoutURI,
			Subject: userID, SessionID: sessionID, Token: token, Status: "pending", NextAt: now}
		raw, err := json.Marshal(job)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		status, _ := json.Marshal(Status{Status: "pending", UpdatedAt: now})
		if err := enqueueScript.Run(ctx, n.rdb, []string{pendingKey, statusKey + jti},
			strconv.FormatInt(now, 10), string(status), string(raw),
			strconv.FormatInt(int64(retention/time.Second), 10)).Err(); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("enqueue logout token: %w", err)
		}
	}
	return firstErr
}

// Run starts the single dispatcher owned by this process. Multiple auth
// replicas can run it: claiming a due job is atomic in Redis.
func (n *Notifier) Run(ctx context.Context) error {
	n.mu.Lock()
	if n.started {
		n.mu.Unlock()
		return errors.New("backchannel: dispatcher already started")
	}
	n.started = true
	runCtx, cancel := context.WithCancel(ctx)
	n.cancel = cancel
	n.mu.Unlock()

	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		ticker := time.NewTicker(n.Poll)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				n.dispatchDue(runCtx)
			}
		}
	}()
	return nil
}

func (n *Notifier) Stop() {
	n.mu.Lock()
	cancel := n.cancel
	n.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	n.wg.Wait()
}

func (n *Notifier) dispatchDue(ctx context.Context) {
	now := time.Now().Unix()
	items, err := claimScript.Run(ctx, n.rdb, []string{pendingKey, activeKey},
		strconv.FormatInt(now, 10), strconv.Itoa(claimBatch), strconv.FormatInt(int64(n.Lease/time.Second), 10)).StringSlice()
	if err != nil || len(items) == 0 {
		return
	}
	for _, item := range items {
		// 关闭中的取消应立即停止本轮剩余投递，而不是逐个等满 5s 超时。
		if ctx.Err() != nil {
			return
		}
		n.deliver(ctx, item)
	}
}

func (n *Notifier) deliver(ctx context.Context, raw string) {
	var job Job
	if err := json.Unmarshal([]byte(raw), &job); err != nil {
		n.finish(ctx, raw, raw, "failed", time.Now().Unix())
		return
	}
	if ctx.Err() != nil {
		// 关闭导致的取消不是投递失败：不消耗重试预算，也不摘除认领，
		// 作业留在 active 中等租约到期后由下一轮重新认领。
		return
	}
	form := url.Values{"logout_token": {job.Token}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, job.URI, strings.NewReader(form.Encode()))
	if err != nil {
		// 无法构造的 URI 是永久失败，直接进死信。
		n.finish(ctx, raw, raw, "failed", time.Now().Unix())
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := n.client.Do(req)
	status, detail := "delivered", ""
	switch {
	case ctx.Err() != nil:
		// 请求被关闭信号中断，结果未知：交给租约重投，不算一次尝试。
		return
	case err != nil:
		status, detail = "retrying", err.Error()
	default:
		_, _ = readAndClose(resp)
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			status, detail = "retrying", "rp status "+resp.Status
		}
	}
	job.Attempts++
	next := time.Now().Unix()
	if status == "retrying" {
		if job.Attempts >= n.MaxRetry {
			status = "failed"
		} else {
			delay := n.BaseDelay * (1 << (job.Attempts - 1))
			next = time.Now().Add(delay).Unix()
		}
	}
	job.Status, job.LastError, job.NextAt = status, detail, next
	state, _ := json.Marshal(Status{Status: status, Attempts: job.Attempts, LastError: detail, UpdatedAt: next})
	pipeline := n.rdb.TxPipeline()
	pipeline.Set(ctx, statusKey+job.JTI, string(state), retention)
	_, _ = pipeline.Exec(ctx)
	updated, err := json.Marshal(job)
	if err != nil {
		// 无法序列化就退回原始成员：宁可重试计数不前进，也不能丢掉事件。
		updated = []byte(raw)
	}
	n.finish(ctx, raw, string(updated), status, next)
}

// finish 把 claim 得到的成员从 active 摘除，并把携带最新尝试次数的成员写回
// pending 或 dead。死信同时按时间水位修剪，避免永久增长的失败集合。
func (n *Notifier) finish(ctx context.Context, claimed, updated, status string, score int64) {
	cutoff := time.Now().Unix() - int64(retention/time.Second)
	_, _ = finishScript.Run(ctx, n.rdb, []string{pendingKey, activeKey, deadKey},
		claimed, status, strconv.FormatInt(score, 10), updated, strconv.FormatInt(cutoff, 10)).Result()
}

func readAndClose(resp *http.Response) ([]byte, error) {
	defer resp.Body.Close()
	buf := make([]byte, 256)
	_, err := resp.Body.Read(buf)
	return buf, err
}

func (n *Notifier) Status(ctx context.Context, jti string) (Status, error) {
	var out Status
	raw, err := n.rdb.Get(ctx, statusKey+jti).Result()
	if err != nil {
		return out, err
	}
	err = json.Unmarshal([]byte(raw), &out)
	return out, err
}

func (n *Notifier) Stats(ctx context.Context) (pending, active, failed int64, err error) {
	pending, err = n.rdb.ZCard(ctx, pendingKey).Result()
	if err != nil {
		return
	}
	active, err = n.rdb.ZCard(ctx, activeKey).Result()
	if err != nil {
		return
	}
	failed, err = n.rdb.ZCard(ctx, deadKey).Result()
	return
}

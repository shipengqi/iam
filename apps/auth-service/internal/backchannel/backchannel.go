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
	"sync"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/redis/go-redis/v9"
)

const (
	pendingKey = "iam:bc:pending"
	activeKey  = "iam:bc:active"
	deadKey    = "iam:bc:dead"
	statusKey  = "iam:bc:job:"
	retention  = 8 * 24 * time.Hour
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
		client: &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}},
		BaseDelay: time.Second, MaxRetry: 5, Poll: 250 * time.Millisecond, Lease: 30 * time.Second,
	}
}

// jti 只由稳定事实派生：同一会话对同一客户端的重复登出不会生成新事件，
// RP 的本地会话删除因此可以幂等。不同会话/客户端仍是独立事件。
func eventJTI(tenantID, clientID, sessionID, subject string) string {
	sum := sha256.Sum256([]byte(tenantID + "\x00" + clientID + "\x00" + sessionID + "\x00" + subject + "\x00backchannel-logout"))
	return hex.EncodeToString(sum[:])
}

var enqueueScript = redis.NewScript(`
if redis.call('SET', KEYS[2], ARGV[2], 'NX') then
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

var finishScript = redis.NewScript(`
redis.call('ZREM', KEYS[2], ARGV[1])
if ARGV[2] == 'delivered' then
  return 1
elseif ARGV[2] == 'failed' then
  redis.call('ZADD', KEYS[3], ARGV[3], ARGV[1])
else
  redis.call('ZADD', KEYS[1], ARGV[3], ARGV[1])
end
return 1
`)

// NotifySessionLogout signs and enqueues one notification per registered RP.
// A client that requires a sid is skipped when the session cannot be proven.
func (n *Notifier) NotifySessionLogout(ctx context.Context, tenantID, userID, sessionID string, clients []*oidc.Client) error {
	var firstErr error
	now := time.Now().Unix()
	for _, client := range clients {
		if client == nil || client.Status != "active" || client.TenantID != tenantID ||
			client.BackChannelLogoutURI == "" || (client.BackChannelLogoutSessionRequired && sessionID == "") {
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
			strconv.FormatInt(now, 10), string(status), string(raw)).Err(); err != nil && firstErr == nil {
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
		strconv.FormatInt(now, 10), "20", strconv.FormatInt(int64(n.Lease/time.Second), 10)).StringSlice()
	if err != nil || len(items) == 0 {
		return
	}
	for _, item := range items {
		n.deliver(ctx, item)
	}
}

func (n *Notifier) deliver(ctx context.Context, raw string) {
	var job Job
	if err := json.Unmarshal([]byte(raw), &job); err != nil {
		_, _ = finishScript.Run(ctx, n.rdb, []string{pendingKey, activeKey, deadKey}, raw, "failed",
			strconv.FormatInt(time.Now().Unix(), 10)).Result()
		return
	}
	form := url.Values{"logout_token": {job.Token}}
	resp, err := n.client.PostForm(job.URI, form)
	status, detail := "delivered", ""
	if err != nil {
		status, detail = "retrying", err.Error()
	} else {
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
	_, _ = finishScript.Run(ctx, n.rdb, []string{pendingKey, activeKey, deadKey}, raw, status,
		strconv.FormatInt(next, 10)).Result()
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

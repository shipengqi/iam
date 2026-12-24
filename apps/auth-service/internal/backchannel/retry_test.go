package backchannel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/redis/go-redis/v9"
)

func newTestNotifier(t *testing.T) (*Notifier, *redis.Client, *miniredis.Miniredis) {
	t.Helper()
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() {
		_ = rdb.Close()
		mr.Close()
	})
	keys := oidc.NewKeyManager("http://127.0.0.1:8080", oidc.NewTestGate(nil, nil, nil, ""))
	if _, err := keys.GenerateKey(""); err != nil {
		t.Fatal(err)
	}
	n := New(rdb, keys)
	n.SetHTTPClient(&http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}})
	n.BaseDelay = 2 * time.Second
	n.Poll = 10 * time.Millisecond
	n.MaxRetry = 3
	return n, rdb, mr
}

func mustJobJSON(t *testing.T, job Job) string {
	t.Helper()
	raw, err := json.Marshal(job)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// onlyPending 断言 pending 里恰好一个成员并返回它。deliver 回写 pending 时
// 必须替换成已经递增的作业，所以成员本身就是下次 claim 的输入。
func onlyPending(t *testing.T, rdb *redis.Client) string {
	t.Helper()
	members, err := rdb.ZRange(context.Background(), pendingKey, 0, -1).Result()
	if err != nil {
		t.Fatal(err)
	}
	if len(members) != 1 {
		t.Fatalf("pending members = %d (%v), want 1", len(members), members)
	}
	return members[0]
}

func decodeJob(t *testing.T, member string) Job {
	t.Helper()
	var job Job
	if err := json.Unmarshal([]byte(member), &job); err != nil {
		t.Fatal(err)
	}
	return job
}

// deliverOnce 复现真实投递链路：claim 把成员从 pending 搬到 active（lease），
// deliver 再从 active 摘除并按结果回写。跳过 claim 会让旧成员留在 pending。
func deliverOnce(t *testing.T, n *Notifier, rdb *redis.Client, member string) {
	t.Helper()
	ctx := context.Background()
	if err := rdb.ZRem(ctx, pendingKey, member).Err(); err != nil {
		t.Fatal(err)
	}
	if err := rdb.ZAdd(ctx, activeKey, redis.Z{Score: float64(time.Now().Unix()), Member: member}).Err(); err != nil {
		t.Fatal(err)
	}
	n.deliver(ctx, member)
}

func failingRP(t *testing.T, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestDeliverPersistsAttemptsAndDeadLetters 是 AUTH-06 的核心回归：
// 每次重试必须把递增后的 Attempts 写回队列，否则作业永远停在第一次、
// 既不会退避也不会进死信。
func TestDeliverPersistsAttemptsAndDeadLetters(t *testing.T) {
	n, rdb, mr := newTestNotifier(t)
	ctx := context.Background()
	rp := failingRP(t, http.StatusServiceUnavailable)

	raw := mustJobJSON(t, Job{JTI: "j_retry", TenantID: "t1", ClientID: "c1", URI: rp.URL,
		Subject: "u1", SessionID: "s1", Token: "logout-token", Status: "pending", NextAt: time.Now().Unix()})

	deliverOnce(t, n, rdb, raw)
	first := onlyPending(t, rdb)
	job1 := decodeJob(t, first)
	if job1.Attempts != 1 {
		t.Fatalf("attempts after first failure = %d, want 1", job1.Attempts)
	}

	deliverOnce(t, n, rdb, first)
	second := onlyPending(t, rdb)
	job2 := decodeJob(t, second)
	if job2.Attempts != 2 {
		t.Fatalf("attempts after second failure = %d, want 2 (attempt counter was reset to 0)", job2.Attempts)
	}
	if job2.NextAt-job1.NextAt < 1 {
		t.Fatalf("retry schedule did not advance: first next_at=%d second next_at=%d", job1.NextAt, job2.NextAt)
	}

	deliverOnce(t, n, rdb, second)
	pending, active, failed, err := n.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if pending != 0 || active != 0 || failed != 1 {
		t.Fatalf("queue pending=%d active=%d failed=%d, want 0/0/1 after MaxRetry", pending, active, failed)
	}
	dead, err := rdb.ZRange(ctx, deadKey, 0, -1).Result()
	if err != nil || len(dead) != 1 {
		t.Fatalf("dead letters = %v err=%v, want exactly one", dead, err)
	}
	if job3 := decodeJob(t, dead[0]); job3.Attempts != n.MaxRetry || job3.Status != "failed" {
		t.Fatalf("dead letter attempts=%d status=%q, want %d/failed", job3.Attempts, job3.Status, n.MaxRetry)
	}

	status, err := n.Status(ctx, "j_retry")
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	if status.Status != "failed" || status.Attempts != n.MaxRetry {
		t.Fatalf("status=%q attempts=%d, want failed/%d", status.Status, status.Attempts, n.MaxRetry)
	}
	// 状态键必须有 TTL：它只承担去重和查询，不能随事件一起永久留存。
	if ttl := mr.TTL(statusKey + "j_retry"); ttl <= 0 || ttl > retention {
		t.Fatalf("status key ttl = %v, want (0, %v]", ttl, retention)
	}
}

// TestDeliverRemovesJobOnSuccess：2xx 后作业离开 pending/active，且不进死信。
func TestDeliverRemovesJobOnSuccess(t *testing.T) {
	n, rdb, _ := newTestNotifier(t)
	ctx := context.Background()
	rp := failingRP(t, http.StatusNoContent)
	raw := mustJobJSON(t, Job{JTI: "j_ok", TenantID: "t1", ClientID: "c1", URI: rp.URL,
		Subject: "u1", SessionID: "s1", Token: "logout-token", Status: "pending", NextAt: time.Now().Unix()})
	deliverOnce(t, n, rdb, raw)

	pending, active, failed, err := n.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if pending != 0 || active != 0 || failed != 0 {
		t.Fatalf("queue pending=%d active=%d failed=%d, want drained", pending, active, failed)
	}
	status, err := n.Status(ctx, "j_ok")
	if err != nil {
		t.Fatal(err)
	}
	if status.Status != "delivered" || status.Attempts != 1 {
		t.Fatalf("status=%q attempts=%d, want delivered/1", status.Status, status.Attempts)
	}
}

// TestFinishTrimsStaleDeadLetters：死信集合按时间水位修剪，不能永久增长。
func TestFinishTrimsStaleDeadLetters(t *testing.T) {
	n, rdb, _ := newTestNotifier(t)
	ctx := context.Background()
	rp := failingRP(t, http.StatusInternalServerError)

	if err := rdb.ZAdd(ctx, deadKey, redis.Z{Score: 1, Member: "ancient"}).Err(); err != nil {
		t.Fatal(err)
	}
	raw := mustJobJSON(t, Job{JTI: "j_trim", URI: rp.URL, Token: "tok", Status: "pending"})
	n.finish(ctx, raw, raw, "failed", time.Now().Unix())

	dead, err := rdb.ZRange(ctx, deadKey, 0, -1).Result()
	if err != nil {
		t.Fatal(err)
	}
	if len(dead) != 1 || decodeJob(t, dead[0]).JTI != "j_trim" {
		t.Fatalf("dead letters = %v, want only the fresh j_trim entry", dead)
	}
}

// TestEnqueueDedupesAndSetsRetention：同一会话/客户端的重复登出只入队一次，
// 且去重用的状态键带保留期。
func TestEnqueueDedupesAndSetsRetention(t *testing.T) {
	n, rdb, mr := newTestNotifier(t)
	ctx := context.Background()
	client := &oidc.Client{
		TenantID: "t_enq", ClientID: "rp-enq", Status: "active",
		RedirectURIs:                     []string{"https://rp.example/cb"},
		BackChannelLogoutURI:             "https://rp.example/backchannel",
		BackChannelLogoutSessionRequired: true,
	}
	for i := 0; i < 2; i++ {
		if err := n.NotifySessionLogout(ctx, client.TenantID, "u_enq", "sid_enq", []*oidc.Client{client}); err != nil {
			t.Fatalf("notify %d: %v", i, err)
		}
	}
	if card := rdb.ZCard(ctx, pendingKey).Val(); card != 1 {
		t.Fatalf("pending jobs = %d, want 1 (stable jti must dedupe)", card)
	}
	jti := eventJTI(client.TenantID, client.ClientID, "sid_enq", "u_enq")
	if ttl := mr.TTL(statusKey + jti); ttl <= 0 || ttl > retention {
		t.Fatalf("status key ttl = %v, want (0, %v]", ttl, retention)
	}
}

// TestDispatchClaimsBoundedBatch 是 AUTH-29 的租约回归：认领后每个作业都被
// Lease（30s）锁住，而投递是串行的、单次最多 5s。批量上限因此必须满足
// claimBatch × 5s < Lease，否则租约在整轮投递完成前到期，同一作业会被
// 另一个副本认领并重复投递。
func TestDispatchClaimsBoundedBatch(t *testing.T) {
	n, rdb, _ := newTestNotifier(t)
	ctx := context.Background()

	var served int32
	rp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/x-www-form-urlencoded" {
			t.Errorf("content-type = %q, want application/x-www-form-urlencoded", ct)
		}
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse form: %v", err)
		}
		if token := r.PostForm.Get("logout_token"); token == "" {
			t.Error("logout_token missing from request body")
		}
		atomic.AddInt32(&served, 1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(rp.Close)

	const total = 12
	for i := 0; i < total; i++ {
		raw := mustJobJSON(t, Job{JTI: fmt.Sprintf("j_batch_%02d", i), URI: rp.URL,
			Token: "logout-token", Status: "pending", NextAt: time.Now().Unix()})
		if err := rdb.ZAdd(ctx, pendingKey, redis.Z{Score: float64(time.Now().Unix()), Member: raw}).Err(); err != nil {
			t.Fatal(err)
		}
	}

	n.dispatchDue(ctx)
	if got := atomic.LoadInt32(&served); got != claimBatch {
		t.Fatalf("delivered %d jobs in one round, want %d", got, claimBatch)
	}
	pending, active, failed, err := n.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if pending != total-claimBatch || active != 0 || failed != 0 {
		t.Fatalf("queue pending=%d active=%d failed=%d, want %d/0/0", pending, active, failed, total-claimBatch)
	}

	// 剩余作业在下一轮继续派发，批量上限不阻塞整体排空。
	n.dispatchDue(ctx)
	if got := atomic.LoadInt32(&served); got != 2*claimBatch {
		t.Fatalf("delivered %d jobs after two rounds, want %d", got, 2*claimBatch)
	}
	if pending, active, _, err = n.Stats(ctx); err != nil {
		t.Fatal(err)
	} else if pending != total-2*claimBatch || active != 0 {
		t.Fatalf("after second round pending=%d active=%d, want %d/0", pending, active, total-2*claimBatch)
	}
}

// TestDeliverAbortsOnContextCancellation 覆盖 AUTH-29 的关闭路径：
// 请求必须绑定调用方 ctx，关闭时立即中断在途投递，而不是等满 client 超时；
// 被中断的作业不算一次失败尝试，留在 active 中让租约重投。
func TestDeliverAbortsOnContextCancellation(t *testing.T) {
	n, rdb, _ := newTestNotifier(t)

	release := make(chan struct{})
	started := make(chan struct{})
	var once sync.Once
	rp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(started) })
		<-release
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(func() {
		close(release)
		rp.Close()
	})
	raw := mustJobJSON(t, Job{JTI: "j_cancel", TenantID: "t1", ClientID: "c1", URI: rp.URL,
		Subject: "u1", Token: "logout-token", Status: "pending", NextAt: time.Now().Unix()})

	if err := rdb.ZAdd(context.Background(), activeKey, redis.Z{Score: float64(time.Now().Unix()), Member: raw}).Err(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		select {
		case <-started:
		case <-time.After(3 * time.Second):
		}
		cancel()
	}()

	begin := time.Now()
	n.deliver(ctx, raw)
	elapsed := time.Since(begin)
	if elapsed > 2*time.Second {
		t.Fatalf("deliver blocked %v after cancellation, want immediate return", elapsed)
	}

	// 中断的投递既不能记为成功，也不能消耗重试预算。
	if _, err := n.Status(context.Background(), "j_cancel"); !errors.Is(err, redis.Nil) {
		t.Fatalf("status after cancelled delivery = %v, want no status key", err)
	}
	pending, active, failed, err := n.Stats(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if pending != 0 || active != 1 || failed != 0 {
		t.Fatalf("queue pending=%d active=%d failed=%d, want 0/1/0 (still leased)", pending, active, failed)
	}
}

func TestBackchannelBlocksPrivateSSRFTargets(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() {
		_ = rdb.Close()
		mr.Close()
	})
	keys := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	if _, err := keys.GenerateKey(""); err != nil {
		t.Fatal(err)
	}
	// 默认生产构造器必须拒绝环回/私有地址，不向本地监听端口发出任何请求。
	n := New(rdb, keys)
	n.MaxRetry = 1
	var hit int32
	rp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hit, 1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(rp.Close)

	ctx := context.Background()
	raw := mustJobJSON(t, Job{JTI: "j_ssrf", TenantID: "t1", ClientID: "c1", URI: rp.URL,
		Subject: "u1", Token: "logout-token", Status: "pending", NextAt: time.Now().Unix()})
	if err := rdb.ZAdd(ctx, pendingKey, redis.Z{Score: float64(time.Now().Unix()), Member: raw}).Err(); err != nil {
		t.Fatal(err)
	}
	deliverOnce(t, n, rdb, raw)
	if atomic.LoadInt32(&hit) != 0 {
		t.Fatalf("SSRF guard failed: loopback RP received %d requests", hit)
	}
	st, err := n.Status(ctx, "j_ssrf")
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if st.Status != "failed" {
		t.Fatalf("status = %+v, want failed", st)
	}
}

// TestStopInterruptsInFlightDelivery 覆盖 AUTH-29 的关闭注册：
// Stop 必须取消派发 ctx 并等待协程退出，在途 HTTP 请求随之中断，而不是
// 阻塞到 client 超时才允许进程关闭。
func TestStopInterruptsInFlightDelivery(t *testing.T) {
	n, rdb, _ := newTestNotifier(t)
	ctx := context.Background()

	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	rp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(started) })
		<-release
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(func() {
		close(release)
		rp.Close()
	})

	raw := mustJobJSON(t, Job{JTI: "j_stop", TenantID: "t1", ClientID: "c1", URI: rp.URL,
		Subject: "u1", Token: "logout-token", Status: "pending", NextAt: time.Now().Unix()})
	if err := rdb.ZAdd(ctx, pendingKey, redis.Z{Score: float64(time.Now().Unix()), Member: raw}).Err(); err != nil {
		t.Fatal(err)
	}

	if err := n.Run(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("dispatcher never attempted delivery")
	}

	begin := time.Now()
	n.Stop()
	if elapsed := time.Since(begin); elapsed > 2*time.Second {
		t.Fatalf("Stop waited %v for an in-flight delivery, want prompt cancellation", elapsed)
	}
	if pending, active, _, err := n.Stats(ctx); err != nil {
		t.Fatal(err)
	} else if pending != 0 || active != 1 {
		t.Fatalf("after Stop pending=%d active=%d, want 0/1 (job left for lease re-claim)", pending, active)
	}
}

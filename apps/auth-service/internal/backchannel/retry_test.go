package backchannel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

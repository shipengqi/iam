package backchannel_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/backchannel"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/redis/go-redis/v9"
)

// TestE2BackchannelRealRedis signs a logout token with a real key ring, queues
// it in real Redis, retries a first 5xx response and deduplicates a repeated
// logout notification by the stable jti. The RP verifier consumes the token
// through the same JWKS/key manager used by the auth service.
func TestE2BackchannelRealRedis(t *testing.T) {
	addr := os.Getenv("B1_REDIS_ADDR")
	if addr == "" {
		t.Skip("B1_REDIS_ADDR is required for real Redis Back-Channel test")
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	ctx := context.Background()
	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Fatalf("redis ping: %v", err)
	}
	t.Cleanup(func() {
		// KEYS is safe here: this prefix is owned by the E2 test and the set is
		// small. Deleting while SCAN iterates can leave stale status keys behind.
		keys, err := rdb.Keys(ctx, "iam:bc:*").Result()
		if err == nil && len(keys) > 0 {
			_ = rdb.Del(ctx, keys...).Err()
		}
		_ = rdb.Close()
	})

	issuer := os.Getenv("AUTH_ISSUER")
	if issuer == "" {
		issuer = "http://127.0.0.1:8080"
	}
	keys := oidc.NewKeyManager(issuer, oidc.NewTestGate(nil, nil, nil, ""))
	if _, err := keys.GenerateKey(""); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var tokens []string
	rp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Errorf("unexpected RP delivery: method=%s content-type=%s", r.Method, r.Header.Get("Content-Type"))
		}
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse logout form: %v", err)
		}
		mu.Lock()
		tokens = append(tokens, r.PostForm.Get("logout_token"))
		attempt := len(tokens)
		mu.Unlock()
		t.Logf("RP received logout token attempt=%d", attempt)
		if attempt == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer rp.Close()

	client := &oidc.Client{
		TenantID: "t_e2_bc", ClientID: "e2-bc-rp", Status: "active",
		RedirectURIs: []string{rp.URL + "/cb"}, PostLogoutRedirectURIs: []string{rp.URL + "/bye"},
		BackChannelLogoutURI: rp.URL + "/backchannel", BackChannelLogoutSessionRequired: true,
	}
	n := backchannel.New(rdb, keys)
	n.SetHTTPClient(rp.Client())
	n.BaseDelay = 50 * time.Millisecond
	n.Poll = 20 * time.Millisecond
	n.MaxRetry = 3
	if err := n.NotifySessionLogout(ctx, client.TenantID, "u_e2", "sid_e2", []*oidc.Client{client}); err != nil {
		t.Fatal(err)
	}
	// A repeated logout of the same session/client must not create a second job.
	if err := n.NotifySessionLogout(ctx, client.TenantID, "u_e2", "sid_e2", []*oidc.Client{client}); err != nil {
		t.Fatal(err)
	}
	if err := n.Run(ctx); err != nil {
		t.Fatal(err)
	}
	defer n.Stop()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		received := len(tokens)
		mu.Unlock()
		if received >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(tokens) != 2 {
		pending, active, failed, statsErr := n.Stats(ctx)
		t.Fatalf("RP received %d notifications, want 2 (one retry, no duplicate job); queue pending=%d active=%d failed=%d statsErr=%v",
			len(tokens), pending, active, failed, statsErr)
	}
	for _, token := range tokens {
		claims, err := keys.VerifyLogoutToken(ctx, token, client.ClientID)
		if err != nil {
			t.Fatalf("RP cannot verify logout token: %v", err)
		}
		if claims.Subject != "u_e2" || claims.SessionID != "sid_e2" || claims.JTI == "" {
			t.Fatalf("unexpected logout claims: %+v", claims)
		}
	}
	pending, active, failed, err := n.Stats(ctx)
	if err != nil || pending != 0 || active != 0 || failed != 0 {
		t.Fatalf("queue not drained: pending=%d active=%d failed=%d err=%v", pending, active, failed, err)
	}
}

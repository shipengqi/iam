package webauthn

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func TestRedisSessionStoreIntegration(t *testing.T) {
	addr := os.Getenv("TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("TEST_REDIS_ADDR not set")
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	defer rdb.Close()
	store := NewRedisSessionStore(rdb)
	ctx := context.Background()
	data := webauthnSessionData()

	if err := store.Save(ctx, "t_test", CeremonyLogin, "redis-session-1", data, DefaultSessionTTL); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Take(ctx, "t_other", CeremonyLogin, "redis-session-1"); err != ErrSessionInvalid {
		t.Fatalf("cross-tenant take must fail: %v", err)
	}
	if got, err := store.Take(ctx, "t_test", CeremonyLogin, "redis-session-1"); err != nil || got.Challenge != data.Challenge {
		t.Fatalf("take: %+v %v", got, err)
	}
	if _, err := store.Take(ctx, "t_test", CeremonyLogin, "redis-session-1"); err != ErrSessionInvalid {
		t.Fatalf("second take must fail: %v", err)
	}

	if err := store.Save(ctx, "t_test", CeremonyRegistration, "redis-session-2", data, 50*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(80 * time.Millisecond)
	if _, err := store.Take(ctx, "t_test", CeremonyRegistration, "redis-session-2"); err != ErrSessionInvalid {
		t.Fatalf("expired session must fail: %v", err)
	}
}

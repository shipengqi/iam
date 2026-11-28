package federation

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func TestRedisStateStoreIntegration(t *testing.T) {
	addr := os.Getenv("TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("TEST_REDIS_ADDR not set")
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	defer rdb.Close()
	store := NewRedisStateStore(rdb)
	ctx := context.Background()
	data := StateData{ProviderKey: "google", ReturnURL: "/dashboard", Expires: time.Now().Add(time.Minute)}

	if err := store.Save(ctx, "t_test", "state-1", data, DefaultStateTTL); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Take(ctx, "t_other", "state-1"); err != ErrStateInvalid {
		t.Fatalf("cross-tenant take must fail: %v", err)
	}
	if got, err := store.Take(ctx, "t_test", "state-1"); err != nil || got.ProviderKey != "google" {
		t.Fatalf("take: %+v %v", got, err)
	}
	if _, err := store.Take(ctx, "t_test", "state-1"); err != ErrStateInvalid {
		t.Fatalf("second take must fail: %v", err)
	}

	if err := store.Save(ctx, "t_test", "state-2", data, 30*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	if _, err := store.Take(ctx, "t_test", "state-2"); err != ErrStateInvalid {
		t.Fatalf("expired state must fail: %v", err)
	}
}

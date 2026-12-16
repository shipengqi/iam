package cache

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func TestMemoryL1Expires(t *testing.T) {
	c := NewMemoryL1()
	c.Set("k", "v", 20*time.Millisecond)
	if v, ok := c.Get("k"); !ok || v != "v" {
		t.Fatalf("get = %q/%v", v, ok)
	}
	time.Sleep(30 * time.Millisecond)
	if _, ok := c.Get("k"); ok {
		t.Fatal("expired entry should miss")
	}
	if len(c.(*memoryL1).items) != 0 {
		t.Fatalf("expired entry should be removed, items = %d", len(c.(*memoryL1).items))
	}
}

func TestMemoryL1BoundedAndEvictsLRU(t *testing.T) {
	c := NewMemoryL1WithLimit(3)
	c.Set("k1", "v1", time.Minute)
	c.Set("k2", "v2", time.Minute)
	c.Set("k3", "v3", time.Minute)
	if _, ok := c.Get("k1"); !ok {
		t.Fatal("k1 missing")
	}
	c.Set("k4", "v4", time.Minute)

	inner := c.(*memoryL1)
	if len(inner.items) > 3 || len(inner.elems) > 3 || inner.order.Len() > 3 {
		t.Fatalf("cache not bounded: items=%d elems=%d order=%d", len(inner.items), len(inner.elems), inner.order.Len())
	}
	if _, ok := c.Get("k2"); ok {
		t.Fatal("least recently used key k2 should be evicted")
	}
	for _, key := range []string{"k1", "k3", "k4"} {
		if _, ok := c.Get(key); !ok {
			t.Fatalf("%s should remain", key)
		}
	}
}

func TestMemoryL1UpdateDoesNotGrow(t *testing.T) {
	c := NewMemoryL1WithLimit(2)
	c.Set("k1", "v1", time.Minute)
	c.Set("k1", "v2", time.Minute)
	inner := c.(*memoryL1)
	if len(inner.items) != 1 || inner.order.Len() != 1 {
		t.Fatalf("update grew cache: items=%d order=%d", len(inner.items), inner.order.Len())
	}
	if v, ok := c.Get("k1"); !ok || v != "v2" {
		t.Fatalf("updated k1 = %q/%v", v, ok)
	}
	c.Set("k2", "v2", time.Minute)
	if v, ok := c.Get("k1"); !ok || v != "v2" {
		t.Fatalf("k1 after k2 = %q/%v", v, ok)
	}
	if v, ok := c.Get("k2"); !ok || v != "v2" {
		t.Fatalf("k2 = %q/%v", v, ok)
	}
}

func TestMemoryL1DeleteAndClear(t *testing.T) {
	c := NewMemoryL1WithLimit(4)
	c.Set("k1", "v1", time.Minute)
	c.Delete("k1")
	inner := c.(*memoryL1)
	if len(inner.items) != 0 || len(inner.elems) != 0 || inner.order.Len() != 0 {
		t.Fatalf("delete left stale state: items=%d elems=%d order=%d", len(inner.items), len(inner.elems), inner.order.Len())
	}
	c.Set("k2", "v2", time.Minute)
	c.Clear()
	if len(inner.items) != 0 || len(inner.elems) != 0 || inner.order.Len() != 0 {
		t.Fatalf("clear left stale state: items=%d elems=%d order=%d", len(inner.items), len(inner.elems), inner.order.Len())
	}
}

type recordingL1 struct {
	values map[string]string
	ttls   map[string]time.Duration
	sets   int
}

func newRecordingL1() *recordingL1 {
	return &recordingL1{values: map[string]string{}, ttls: map[string]time.Duration{}}
}

func (l *recordingL1) Get(key string) (string, bool) {
	v, ok := l.values[key]
	return v, ok
}

func (l *recordingL1) Set(key, value string, ttl time.Duration) {
	l.sets++
	l.values[key] = value
	l.ttls[key] = ttl
}

func (l *recordingL1) Delete(key string) {
	delete(l.values, key)
	delete(l.ttls, key)
}

func (l *recordingL1) Clear() {
	l.values = map[string]string{}
	l.ttls = map[string]time.Duration{}
}

type fakeRedisOps struct {
	value    string
	getErr   error
	pttl     time.Duration
	pttlErr  error
	setErr   error
	delErr   error
	setCalls int
	delCalls int
}

func (r *fakeRedisOps) Get(context.Context, string) (string, error) {
	return r.value, r.getErr
}

func (r *fakeRedisOps) PTTL(context.Context, string) (time.Duration, error) {
	return r.pttl, r.pttlErr
}

func (r *fakeRedisOps) Set(context.Context, string, string, time.Duration) error {
	r.setCalls++
	return r.setErr
}

func (r *fakeRedisOps) Del(context.Context, ...string) error {
	r.delCalls++
	return r.delErr
}

func TestLayeredGetBackfillTTLCappedByPTTL(t *testing.T) {
	tests := []struct {
		name    string
		pttl    time.Duration
		wantTTL time.Duration
	}{
		{"short redis ttl caps l1", 5 * time.Second, 5 * time.Second},
		{"long redis ttl capped at default", time.Hour, defaultL1TTL},
		{"no redis expiry uses default cap", -time.Millisecond, defaultL1TTL},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l1 := newRecordingL1()
			c := &Layered{l1: l1, redis: &fakeRedisOps{value: "v", pttl: tt.pttl}}
			got, err := c.Get(context.Background(), "k")
			if err != nil || got != "v" {
				t.Fatalf("Get() = %q, %v; want v, nil", got, err)
			}
			if l1.ttls["k"] != tt.wantTTL {
				t.Fatalf("l1 ttl = %v, want %v", l1.ttls["k"], tt.wantTTL)
			}
		})
	}
}

func TestLayeredGetSkipsBackfillWhenKeyVanishedOrPTTLFails(t *testing.T) {
	tests := []struct {
		name string
		ops  *fakeRedisOps
	}{
		{"key vanished before pttl", &fakeRedisOps{value: "v", pttl: -2 * time.Millisecond}},
		{"pttl failed", &fakeRedisOps{value: "v", pttl: time.Minute, pttlErr: errors.New("pttl failed")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l1 := newRecordingL1()
			c := &Layered{l1: l1, redis: tt.ops}
			got, err := c.Get(context.Background(), "k")
			if err != nil || got != "v" {
				t.Fatalf("Get() = %q, %v; want v, nil", got, err)
			}
			if l1.sets != 0 {
				t.Fatalf("l1 backfilled %d times, want 0", l1.sets)
			}
		})
	}
}

func TestLayeredGetMissingAndL1Hit(t *testing.T) {
	l1 := newRecordingL1()
	l1.Set("hit", "cached", time.Minute)
	ops := &fakeRedisOps{getErr: redis.Nil}
	c := &Layered{l1: l1, redis: ops}
	if got, err := c.Get(context.Background(), "hit"); err != nil || got != "cached" {
		t.Fatalf("l1 hit = %q, %v", got, err)
	}
	if got, err := c.Get(context.Background(), "miss"); err != nil || got != "" {
		t.Fatalf("missing key = %q, %v; want empty, nil", got, err)
	}
	if _, ok := l1.Get("miss"); ok {
		t.Fatal("missing key must not be backfilled")
	}
}

func TestLayeredSetWritesRedisBeforeL1(t *testing.T) {
	l1 := newRecordingL1()
	ops := &fakeRedisOps{setErr: errors.New("redis down")}
	c := &Layered{l1: l1, redis: ops}
	if err := c.Set(context.Background(), "k", "v", time.Minute); err == nil {
		t.Fatal("expected redis write error")
	}
	if l1.sets != 0 {
		t.Fatal("l1 must not be populated when redis write fails")
	}

	ops.setErr = nil
	if err := c.Set(context.Background(), "k", "v2", 2*time.Minute); err != nil {
		t.Fatal(err)
	}
	if got, ok := l1.Get("k"); !ok || got != "v2" || l1.ttls["k"] != 2*time.Minute {
		t.Fatalf("l1 after set = %q/%v ttl=%v", got, ok, l1.ttls["k"])
	}
}

func TestMemoryL1ConcurrentExpiryAndSet(t *testing.T) {
	c := NewMemoryL1WithLimit(32)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				c.Set("key", "expiring", time.Nanosecond)
				_, _ = c.Get("key")
				c.Set("key", "fresh", time.Minute)
				_, _ = c.Get("key")
				c.Delete("other")
			}
		}()
	}
	wg.Wait()
	if v, ok := c.Get("key"); !ok || v != "fresh" {
		t.Fatalf("final key = %q/%v, want fresh", v, ok)
	}
}

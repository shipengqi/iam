package cache

import (
	"sync"
	"testing"
	"time"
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

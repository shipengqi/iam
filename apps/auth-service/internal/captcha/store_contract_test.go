package captcha

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime/contracttest"
)

// 本文件测的是 adapter 的四态领域映射，而不是裸 Credential：
// NotFound → 空结果,nil；Consumed → 返回固化的 kind 与答案；
// Conflict/Unavailable → 503。
func TestStoreTakeFourStateMapping(t *testing.T) {
	ctx := context.Background()
	mem := NewStore(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))

	kind, answer, err := mem.Take(ctx, "absent")
	if kind != "" || answer != "" || err != nil {
		t.Fatalf("absent captcha = %q/%q/%v", kind, answer, err)
	}

	if err := mem.Save(ctx, "id1", KindImage, "abcd", time.Minute); err != nil {
		t.Fatal(err)
	}
	kind, answer, err = mem.Take(ctx, "id1")
	if kind != KindImage || answer != "abcd" || err != nil {
		t.Fatalf("take = %q/%q/%v", kind, answer, err)
	}
	// 一次性消费，重放回到 NotFound。
	if kind, _, _ = mem.Take(ctx, "id1"); kind != "" {
		t.Fatal("captcha replay must return not-found")
	}

	if err := mem.Save(ctx, "id2", KindBehavior, `{"x":1}`, time.Minute); err != nil {
		t.Fatal(err)
	}
	kind, answer, err = mem.Take(ctx, "id2")
	if kind != KindBehavior || answer != `{"x":1}` || err != nil {
		t.Fatalf("kind must survive round trip: %q/%q/%v", kind, answer, err)
	}
}

func TestStoreTakeSystemErrorsAre503(t *testing.T) {
	ctx := context.Background()
	stores := map[string]Store{
		"conflict":    NewStore(onetime.New(onetime.NewConflictBackend(99, nil), onetime.DefaultMaxAttempts)),
		"unavailable": NewStore(onetime.New(onetime.NewConflictBackend(0, errors.New("redis down")), onetime.DefaultMaxAttempts)),
	}
	for name, store := range stores {
		kind, answer, err := store.Take(ctx, "id")
		if kind != "" || answer != "" {
			t.Fatalf("%s Take = %q/%q", name, kind, answer)
		}
		contracttest.AssertStateUnavailable(t, err)
	}
}

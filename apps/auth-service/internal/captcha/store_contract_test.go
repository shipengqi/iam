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
// NotFound → false,nil；Consumed → 比对答案；Conflict/Unavailable → 503。
func TestStoreVerifyFourStateMapping(t *testing.T) {
	ctx := context.Background()
	mem := NewStore(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))

	// NotFound：没有验证码是良性结果。
	if ok, err := mem.Verify(ctx, "absent", "ABCD"); ok || err != nil {
		t.Fatalf("absent captcha = %v/%v, want false,nil", ok, err)
	}
	if value, err := mem.VerifyWithValue(ctx, "absent"); value != "" || err != nil {
		t.Fatalf("absent value = %q/%v, want empty,nil", value, err)
	}

	// Consumed：一次性成功，重放回到 NotFound。
	if err := mem.Save(ctx, "id1", "abcd", time.Minute); err != nil {
		t.Fatal(err)
	}
	if ok, err := mem.Verify(ctx, "id1", "ABCD"); !ok || err != nil {
		t.Fatalf("verify = %v/%v, want true,nil", ok, err)
	}
	if ok, err := mem.Verify(ctx, "id1", "ABCD"); ok || err != nil {
		t.Fatalf("replay = %v/%v, want false,nil", ok, err)
	}

	// Consumed：VerifyWithValue 返回原文。
	if err := mem.Save(ctx, "id2", "wxyz", time.Minute); err != nil {
		t.Fatal(err)
	}
	if value, err := mem.VerifyWithValue(ctx, "id2"); value != "wxyz" || err != nil {
		t.Fatalf("value = %q/%v, want wxyz,nil", value, err)
	}
}

func TestStoreVerifySystemErrorsAre503(t *testing.T) {
	ctx := context.Background()
	stores := map[string]Store{
		"conflict":    NewStore(onetime.New(onetime.NewConflictBackend(99, nil), onetime.DefaultMaxAttempts)),
		"unavailable": NewStore(onetime.New(onetime.NewConflictBackend(0, errors.New("redis down")), onetime.DefaultMaxAttempts)),
	}
	for name, store := range stores {
		ok, err := store.Verify(ctx, "id", "ABCD")
		if ok {
			t.Fatalf("%s Verify returned true", name)
		}
		contracttest.AssertStateUnavailable(t, err)

		value, err := store.VerifyWithValue(ctx, "id")
		if value != "" {
			t.Fatalf("%s VerifyWithValue = %q", name, value)
		}
		contracttest.AssertStateUnavailable(t, err)
	}
}

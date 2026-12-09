package captcha_test

import (
	"context"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
)

// Store 只负责「按 id 原子取回并消费 kind + 答案」，答案比对属于 Gate。
func TestMemoryStoreTakeOnce(t *testing.T) {
	s := captcha.NewMemoryStore()
	ctx := context.Background()
	if err := s.Save(ctx, "c1", captcha.KindImage, "Ab3D", time.Minute); err != nil {
		t.Fatal(err)
	}
	kind, answer, err := s.Take(ctx, "c1")
	if err != nil || kind != captcha.KindImage || answer != "Ab3D" {
		t.Fatalf("take = %q/%q/%v", kind, answer, err)
	}
	kind, _, err = s.Take(ctx, "c1")
	if err != nil || kind != "" {
		t.Fatalf("captcha must be single-use: %q/%v", kind, err)
	}
}

func TestMemoryStoreExpires(t *testing.T) {
	s := captcha.NewMemoryStore()
	ctx := context.Background()
	if err := s.Save(ctx, "c3", captcha.KindImage, "ABCD", time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	kind, _, err := s.Take(ctx, "c3")
	if err != nil || kind != "" {
		t.Fatalf("expired captcha = %q/%v", kind, err)
	}
}

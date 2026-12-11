package captcha_test

import (
	"context"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
)

// Store 只负责「按 id 原子取回并消费 scope + 答案」，答案比对属于 Gate。
func TestMemoryStoreTakeOnce(t *testing.T) {
	s := captcha.NewMemoryStore()
	ctx := context.Background()
	scope := captcha.Scope{Kind: captcha.KindImage}
	if err := s.Save(ctx, "c1", scope, "Ab3D", time.Minute); err != nil {
		t.Fatal(err)
	}
	got, answer, err := s.Take(ctx, "c1")
	if err != nil || got != scope || answer != "Ab3D" {
		t.Fatalf("take = %+v/%q/%v", got, answer, err)
	}
	got, _, err = s.Take(ctx, "c1")
	if err != nil || got != (captcha.Scope{}) {
		t.Fatalf("captcha must be single-use: %+v/%v", got, err)
	}
}

func TestMemoryStoreExpires(t *testing.T) {
	s := captcha.NewMemoryStore()
	ctx := context.Background()
	if err := s.Save(ctx, "c3", captcha.Scope{Kind: captcha.KindImage}, "ABCD", time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	got, _, err := s.Take(ctx, "c3")
	if err != nil || got != (captcha.Scope{}) {
		t.Fatalf("expired captcha = %+v/%v", got, err)
	}
}

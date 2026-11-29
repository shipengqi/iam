package captcha_test

import (
	"bytes"
	"context"
	"image/png"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
)

func TestGeneratePNG(t *testing.T) {
	g := captcha.NewGenerator()
	id, answer, data, err := g.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if id == "" || len(answer) != 4 {
		t.Fatalf("id=%q answer=%q", id, answer)
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("invalid PNG: %v", err)
	}
	if img.Bounds().Dx() != 120 || img.Bounds().Dy() != 40 {
		t.Fatalf("unexpected size: %v", img.Bounds())
	}
}

func TestGenerateUniqueIDs(t *testing.T) {
	g := captcha.NewGenerator()
	seen := map[string]bool{}
	for i := 0; i < 20; i++ {
		id, _, _, err := g.Generate()
		if err != nil {
			t.Fatal(err)
		}
		if seen[id] {
			t.Fatalf("duplicate id %q", id)
		}
		seen[id] = true
	}
}

func TestMemoryStoreVerify(t *testing.T) {
	s := captcha.NewMemoryStore()
	ctx := context.Background()
	s.Save(ctx, "c1", "Ab3D", time.Minute)

	ok, err := s.Verify(ctx, "c1", "ab3d") // 大小写不敏感
	if err != nil || !ok {
		t.Fatalf("verify = %v, %v", ok, err)
	}
	// 一次性消费
	ok, _ = s.Verify(ctx, "c1", "Ab3D")
	if ok {
		t.Fatal("captcha should be single-use")
	}
}

func TestMemoryStoreRejectsWrongAndExpired(t *testing.T) {
	s := captcha.NewMemoryStore()
	ctx := context.Background()
	s.Save(ctx, "c2", "ABCD", time.Minute)
	if ok, _ := s.Verify(ctx, "c2", "WRONG"); ok {
		t.Fatal("wrong answer should fail")
	}
	// 错误答案也消费掉（防暴力）
	if ok, _ := s.Verify(ctx, "c2", "ABCD"); ok {
		t.Fatal("captcha consumed after wrong attempt")
	}

	s.Save(ctx, "c3", "ABCD", time.Millisecond)
	time.Sleep(5 * time.Millisecond)
	if ok, _ := s.Verify(ctx, "c3", "ABCD"); ok {
		t.Fatal("expired captcha should fail")
	}
}

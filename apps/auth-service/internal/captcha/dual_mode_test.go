package captcha_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
)

func TestImageGeneratorGenerate(t *testing.T) {
	store := captcha.NewMemoryStore()
	gen := captcha.NewImageGenerator(store, captcha.DefaultTTL)
	ch, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if ch.Mode != captcha.ModeImage || ch.ID == "" {
		t.Fatalf("challenge = %+v", ch)
	}
	if !strings.HasPrefix(ch.Data, "data:image") {
		t.Fatalf("image data = %q", ch.Data[:30])
	}
	answer, _ := store.VerifyWithValue(context.Background(), ch.ID)
	if answer == "" {
		t.Fatal("answer not stored")
	}
}

func TestImageGeneratorVerify(t *testing.T) {
	store := captcha.NewMemoryStore()
	gen := captcha.NewImageGenerator(store, captcha.DefaultTTL)
	store.Save(context.Background(), "test_id", "ABCD", captcha.DefaultTTL)
	ok, err := gen.Verify("test_id", "abcd")
	if err != nil || !ok {
		t.Fatalf("verify = %v, %v", ok, err)
	}
	// 一次性消费
	ok, _ = gen.Verify("test_id", "abcd")
	if ok {
		t.Fatal("captcha should be single-use")
	}
}

func TestBehaviorGeneratorGenerate(t *testing.T) {
	store := captcha.NewMemoryStore()
	gen := captcha.NewBehaviorGenerator(store, captcha.DefaultTTL)
	ch, err := gen.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if ch.Mode != captcha.ModeBehavior || ch.ID == "" {
		t.Fatalf("challenge = %+v", ch)
	}
	if ch.Image == "" || ch.Thumb == "" || ch.Prompt == "" {
		t.Fatalf("incomplete challenge: %+v", ch)
	}
	// 答案坐标已存服务端（用 Peek 方式：直接读 map 不便，这里用 VerifyWithValue 取出）
	answer, _ := store.VerifyWithValue(context.Background(), ch.ID)
	var parsed captcha.CoordinateAnswer
	if err := json.Unmarshal([]byte(answer), &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Points) == 0 {
		t.Fatal("no target points")
	}
}

func TestVerifyCoordinateAnswer(t *testing.T) {
	answer := captcha.CoordinateAnswer{
		Points: []captcha.ClickPoint{{X: 100, Y: 50, W: 20, H: 20}},
	}
	jsonBytes, _ := json.Marshal(answer)
	answerJSON := string(jsonBytes)

	// 目标点中心应通过
	ok, err := captcha.VerifyCoordinateAnswer(answerJSON, 100, 50)
	if err != nil || !ok {
		t.Fatalf("center click should pass: %v, %v", ok, err)
	}
	// 离太远应失败
	ok, _ = captcha.VerifyCoordinateAnswer(answerJSON, 300, 300)
	if ok {
		t.Fatal("far click should fail")
	}
}

func TestParseMode(t *testing.T) {
	if captcha.ParseMode("behavior") != captcha.ModeBehavior {
		t.Fatal("behavior mode")
	}
	if captcha.ParseMode("image") != captcha.ModeImage {
		t.Fatal("image mode")
	}
	if captcha.ParseMode("unknown") != captcha.ModeImage {
		t.Fatal("unknown should default to image")
	}
}

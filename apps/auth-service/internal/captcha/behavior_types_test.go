package captcha_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
)

func admittedPolicy(mode, behavior, difficulty string, ttl int) *tenantadmission.Admission {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.CaptchaImageEnabled = mode == "image"
	cfg.Auth.CaptchaBehaviorEnabled = mode == "behavior"
	cfg.Auth.CaptchaBehaviorType = behavior
	cfg.Auth.CaptchaImageDifficulty = difficulty
	cfg.Auth.CaptchaTTLSeconds = ttl
	return tenantadmission.NewAdmission(cfg, "", 1)
}

func admittedBehavior(behavior string) *tenantadmission.Admission {
	return admittedPolicy("behavior", behavior, "low", 300)
}

// 三种行为类型都签发正确的 Challenge 字段，且目标答案不下发。
func TestBehaviorTypesIssueChallenge(t *testing.T) {
	ctx := context.Background()
	for _, behavior := range []string{"click", "slide", "rotate"} {
		t.Run(behavior, func(t *testing.T) {
			store := captcha.NewMemoryStore()
			ch, err := captcha.NewGate(store).Issue(ctx, admittedBehavior(behavior), captcha.KindBehavior)
			if err != nil {
				t.Fatal(err)
			}
			if ch.Kind != captcha.KindBehavior || string(ch.Behavior) != behavior {
				t.Fatalf("challenge = %+v", ch)
			}
			if ch.ID == "" || ch.Image == "" || ch.Thumb == "" || ch.Prompt == "" || ch.ExpiresIn != 300 {
				t.Fatalf("incomplete challenge: %+v", ch)
			}
			if behavior == "slide" {
				if ch.TileY <= 0 || ch.Width != 300 || ch.Height != 160 {
					t.Fatalf("slide geometry = %+v", ch)
				}
			}
			if behavior == "rotate" && (ch.Width != 220 || ch.Height != 220) {
				t.Fatalf("rotate geometry = %+v", ch)
			}
			body, err := json.Marshal(ch)
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{`"x":`, `"angle":`, `"points":`} {
				if strings.Contains(string(body), secret) {
					t.Fatalf("challenge leaks answer %s: %s", secret, body)
				}
			}
			_, raw, err := store.Take(ctx, ch.ID)
			if err != nil || raw == "" {
				t.Fatalf("answer not stored: %v", err)
			}
		})
	}
}

// 权威 behavior 只来自 adm.Config()：跨类型提交（含 image 文本）一律失败。
func TestBehaviorTypesRejectCrossTypeDowngrade(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		configured string
		attempts   []captcha.Input
	}{
		{"click", []captcha.Input{{Text: "ABCD"}, {X: 10, Y: 10, Angle: 90}}},
		{"slide", []captcha.Input{{Text: "ABCD"}, {X: 10, Y: 10}, {Angle: 90}}},
		{"rotate", []captcha.Input{{Text: "ABCD"}, {X: 10, Y: 10}, {Angle: 90}}},
	}
	for _, tc := range cases {
		t.Run(tc.configured, func(t *testing.T) {
			store := captcha.NewMemoryStore()
			gate := captcha.NewGate(store)
			ch, err := gate.Issue(ctx, admittedBehavior(tc.configured), captcha.KindBehavior)
			if err != nil {
				t.Fatal(err)
			}
			_, raw, err := store.Take(ctx, ch.ID)
			if err != nil || raw == "" {
				t.Fatalf("read answer: %v", err)
			}
			for _, in := range tc.attempts {
				if err := store.Save(ctx, ch.ID, captcha.KindBehavior, raw, time.Minute); err != nil {
					t.Fatal(err)
				}
				in.ID = ch.ID
				if err := gate.Check(ctx, admittedBehavior(tc.configured), nil, in); !isValidation(err) {
					t.Fatalf("attempt %+v must fail, got %v", in, err)
				}
			}
		})
	}
}

func TestSlideVerifyCoordinates(t *testing.T) {
	ctx := context.Background()
	store := captcha.NewMemoryStore()
	gate := captcha.NewGate(store)
	adm := admittedBehavior("slide")
	ch, err := gate.Issue(ctx, adm, captcha.KindBehavior)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := store.Take(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	var answer struct {
		X int `json:"x"`
		Y int `json:"y"`
	}
	if err := json.Unmarshal([]byte(raw), &answer); err != nil {
		t.Fatal(err)
	}
	if ch.TileY != answer.Y {
		t.Fatalf("tile_y = %d, answer y = %d", ch.TileY, answer.Y)
	}
	if err := store.Save(ctx, ch.ID, captcha.KindBehavior, raw, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := gate.Check(ctx, adm, nil, captcha.Input{ID: ch.ID, X: answer.X, Y: answer.Y}); err != nil {
		t.Fatalf("correct slide position: %v", err)
	}
	// 一次性消费：重放失败。
	if err := gate.Check(ctx, adm, nil, captcha.Input{ID: ch.ID, X: answer.X, Y: answer.Y}); !isValidation(err) {
		t.Fatalf("replay must fail, got %v", err)
	}
	if err := store.Save(ctx, ch.ID, captcha.KindBehavior, raw, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := gate.Check(ctx, adm, nil, captcha.Input{ID: ch.ID, X: answer.X + 40, Y: answer.Y}); !isValidation(err) {
		t.Fatalf("wrong slide position must fail, got %v", err)
	}
}

func TestRotateVerifyAngle(t *testing.T) {
	ctx := context.Background()
	store := captcha.NewMemoryStore()
	gate := captcha.NewGate(store)
	adm := admittedBehavior("rotate")
	ch, err := gate.Issue(ctx, adm, captcha.KindBehavior)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := store.Take(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	var answer struct {
		Angle int `json:"angle"`
	}
	if err := json.Unmarshal([]byte(raw), &answer); err != nil {
		t.Fatal(err)
	}
	if answer.Angle < 30 || answer.Angle > 330 {
		t.Fatalf("unexpected target angle %d", answer.Angle)
	}
	// 顺时针 0-359：用户旋转角度 = 360 - 目标角度。
	userAngle := (360 - answer.Angle) % 360
	if err := store.Save(ctx, ch.ID, captcha.KindBehavior, raw, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := gate.Check(ctx, adm, nil, captcha.Input{ID: ch.ID, Angle: userAngle}); err != nil {
		t.Fatalf("correct rotate angle %d (target %d): %v", userAngle, answer.Angle, err)
	}
	if err := store.Save(ctx, ch.ID, captcha.KindBehavior, raw, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := gate.Check(ctx, adm, nil, captcha.Input{ID: ch.ID, Angle: (userAngle + 60) % 360}); !isValidation(err) {
		t.Fatalf("wrong rotate angle must fail, got %v", err)
	}
}

// TTL 与图形难度都从权威配置读取；异常 TTL 回落 DefaultTTL。
func TestCaptchaTTLAndImageDifficultyFromConfig(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		difficulty string
		length     int
	}{
		{"low", 4}, {"medium", 5}, {"high", 6},
	} {
		store := captcha.NewMemoryStore()
		gate := captcha.NewGate(store)
		ch, err := gate.Issue(ctx, admittedPolicy("image", "click", tc.difficulty, 90), captcha.KindImage)
		if err != nil {
			t.Fatal(err)
		}
		if ch.ExpiresIn != 90 {
			t.Fatalf("expires_in = %d, want 90", ch.ExpiresIn)
		}
		_, answer, err := store.Take(ctx, ch.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(answer) != tc.length {
			t.Fatalf("difficulty %s: answer length = %d, want %d", tc.difficulty, len(answer), tc.length)
		}
	}
	for _, behavior := range []string{"click", "slide", "rotate"} {
		ch, err := captcha.NewGate(captcha.NewMemoryStore()).Issue(ctx, admittedPolicy("behavior", behavior, "low", 120), captcha.KindBehavior)
		if err != nil {
			t.Fatal(err)
		}
		if ch.ExpiresIn != 120 {
			t.Fatalf("%s expires_in = %d, want 120", behavior, ch.ExpiresIn)
		}
	}
	ch, err := captcha.NewGate(captcha.NewMemoryStore()).Issue(ctx, admittedPolicy("image", "click", "low", 5), captcha.KindImage)
	if err != nil {
		t.Fatal(err)
	}
	if ch.ExpiresIn != int(captcha.DefaultTTL.Seconds()) {
		t.Fatalf("invalid ttl must fall back to %v, got %d", captcha.DefaultTTL, ch.ExpiresIn)
	}
}

// 行为类型变更（例如 slide -> rotate）后，旧答案不能在新类型下通过。
func TestBehaviorTypeChangeInvalidatesOldAnswer(t *testing.T) {
	ctx := context.Background()
	store := captcha.NewMemoryStore()
	gate := captcha.NewGate(store)
	ch, err := gate.Issue(ctx, admittedBehavior("slide"), captcha.KindBehavior)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := store.Take(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Save(ctx, ch.ID, captcha.KindBehavior, raw, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := gate.Check(ctx, admittedBehavior("rotate"), nil, captcha.Input{ID: ch.ID, Angle: 90}); !isValidation(err) {
		t.Fatalf("slide answer must not verify as rotate, got %v", err)
	}
}

// 官方示例的 click 语义：所有目标按点击顺序提交，逐个校验；乱序或缺项都失败。
func TestClickVerifyOrderedPoints(t *testing.T) {
	ctx := context.Background()
	store := captcha.NewMemoryStore()
	gate := captcha.NewGate(store)
	adm := admittedBehavior("click")
	ch, err := gate.Issue(ctx, adm, captcha.KindBehavior)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := store.Take(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	var answer struct {
		Points []struct {
			X int `json:"x"`
			Y int `json:"y"`
		} `json:"points"`
	}
	if err := json.Unmarshal([]byte(raw), &answer); err != nil {
		t.Fatal(err)
	}
	if len(answer.Points) < 2 {
		t.Fatalf("precondition: expected at least 2 click targets, got %d", len(answer.Points))
	}
	points := make([]captcha.Point, 0, len(answer.Points))
	for _, p := range answer.Points {
		points = append(points, captcha.Point{X: p.X, Y: p.Y})
	}

	if err := store.Save(ctx, ch.ID, captcha.KindBehavior, raw, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := gate.Check(ctx, adm, nil, captcha.Input{ID: ch.ID, Points: points}); err != nil {
		t.Fatalf("ordered points must pass: %v", err)
	}

	if err := store.Save(ctx, ch.ID, captcha.KindBehavior, raw, time.Minute); err != nil {
		t.Fatal(err)
	}
	reversed := append([]captcha.Point{}, points...)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	if err := gate.Check(ctx, adm, nil, captcha.Input{ID: ch.ID, Points: reversed}); !isValidation(err) {
		t.Fatalf("reversed points must fail, got %v", err)
	}

	if err := store.Save(ctx, ch.ID, captcha.KindBehavior, raw, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := gate.Check(ctx, adm, nil, captcha.Input{ID: ch.ID, Points: points[:len(points)-1]}); !isValidation(err) {
		t.Fatalf("missing point must fail, got %v", err)
	}
}

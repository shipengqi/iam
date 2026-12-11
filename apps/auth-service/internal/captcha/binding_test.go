package captcha_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
)

// AUTH-01 回归：挑战的绑定（租户 + 行为子类型）在签发时固化，校验期只做比对。
//
// 修复前的两类降级：
//  1. 记录只存 kind，Check 按「目标租户当前配置」分派——A 租户的挑战可以在 B 租户
//     兑现，admin 改配置后旧挑战也会被改判成别的子类型；
//  2. json.Unmarshal 静默忽略未知字段，slide 答案被别的子类型载荷填充时解成
//     零值 {0,0,0,0}，slide.Validate(0,0,0,0,12) 恰好返回 true → 零解题。

func behaviorScope(tenantID string, behavior captcha.BehaviorType) captcha.Scope {
	return captcha.Scope{TenantID: tenantID, Kind: captcha.KindBehavior, Behavior: behavior}
}

func clickScope(tenantID string) captcha.Scope { return behaviorScope(tenantID, captcha.BehaviorClick) }
func slideScope(tenantID string) captcha.Scope { return behaviorScope(tenantID, captcha.BehaviorSlide) }
func rotateScope(tenantID string) captcha.Scope {
	return behaviorScope(tenantID, captcha.BehaviorRotate)
}

func imageScope(tenantID string) captcha.Scope {
	return captcha.Scope{TenantID: tenantID, Kind: captcha.KindImage}
}

// rearm 把已消费的挑战按原绑定写回，模拟「这张答案还没被用掉」。
// 测试用真实 Store 消费答案，因此需要这一步才能对同一张挑战做多次校验。
func rearm(t *testing.T, store captcha.Store, id string, scope captcha.Scope, raw string) {
	t.Helper()
	if err := store.Save(context.Background(), id, scope, raw, time.Minute); err != nil {
		t.Fatalf("rearm %s: %v", id, err)
	}
}

func tenantCtx(tenantID string) context.Context {
	return domain.WithTenant(context.Background(), tenantID)
}

// 签发即固化：记录里带签发租户与行为子类型，图像挑战不带子类型。
func TestIssueBindsTenantAndBehaviorSubtype(t *testing.T) {
	store := captcha.NewMemoryStore()
	gate := captcha.NewGate(store)
	ctx := tenantCtx("t_a")

	for _, behavior := range []captcha.BehaviorType{
		captcha.BehaviorClick, captcha.BehaviorSlide, captcha.BehaviorRotate,
	} {
		ch, err := gate.Issue(ctx, admittedBehavior(string(behavior)), captcha.KindBehavior)
		if err != nil {
			t.Fatalf("%s: %v", behavior, err)
		}
		scope, _, err := store.Take(ctx, ch.ID)
		if err != nil {
			t.Fatalf("%s: take: %v", behavior, err)
		}
		if scope != behaviorScope("t_a", behavior) {
			t.Fatalf("%s: stored scope = %+v", behavior, scope)
		}
	}

	ch, err := gate.Issue(ctx, admitted("image"), captcha.KindImage)
	if err != nil {
		t.Fatal(err)
	}
	scope, _, err := store.Take(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if scope != imageScope("t_a") {
		t.Fatalf("image scope = %+v", scope)
	}
}

// 跨租户重放：A 租户签发的挑战（答案完全正确）在 B 租户必须无效。
// 同租户同答案仍然通过，证明拒绝来自租户绑定而不是答案本身。
func TestCheckRejectsCrossTenantChallenge(t *testing.T) {
	cases := []struct {
		name  string
		adm   func() *tenantadmission.Admission
		kind  captcha.Kind
		scope func(string) captcha.Scope
		// answer 从记录里的答案构造「正确答案」的提交。
		answer func(t *testing.T, raw string) captcha.Input
	}{
		{
			name: "image", adm: func() *tenantadmission.Admission { return admitted("image") },
			kind: captcha.KindImage, scope: imageScope,
			answer: func(t *testing.T, raw string) captcha.Input {
				return captcha.Input{Text: raw}
			},
		},
		{
			name: "slide", adm: func() *tenantadmission.Admission { return admittedBehavior("slide") },
			kind: captcha.KindBehavior, scope: slideScope,
			answer: func(t *testing.T, raw string) captcha.Input {
				var a struct{ X, Y int }
				if err := json.Unmarshal([]byte(raw), &a); err != nil {
					t.Fatalf("decode slide answer: %v", err)
				}
				return captcha.Input{X: a.X, Y: a.Y}
			},
		},
		{
			name: "click", adm: func() *tenantadmission.Admission { return admittedBehavior("click") },
			kind: captcha.KindBehavior, scope: clickScope,
			answer: func(t *testing.T, raw string) captcha.Input {
				var a struct {
					Points []struct{ X, Y int } `json:"points"`
				}
				if err := json.Unmarshal([]byte(raw), &a); err != nil || len(a.Points) == 0 {
					t.Fatalf("decode click answer: %v", err)
				}
				points := make([]captcha.Point, 0, len(a.Points))
				for _, p := range a.Points {
					points = append(points, captcha.Point{X: p.X, Y: p.Y})
				}
				return captcha.Input{Points: points}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := captcha.NewMemoryStore()
			gate := captcha.NewGate(store)
			adm := tc.adm()
			ctxA, ctxB := tenantCtx("t_a"), tenantCtx("t_b")

			ch, err := gate.Issue(ctxA, adm, tc.kind)
			if err != nil {
				t.Fatal(err)
			}
			_, raw, err := store.Take(ctxA, ch.ID)
			if err != nil {
				t.Fatal(err)
			}
			in := tc.answer(t, raw)
			in.ID = ch.ID

			rearm(t, store, ch.ID, tc.scope("t_a"), raw)
			if err := gate.Check(ctxB, adm, nil, in); !isValidation(err) {
				t.Fatalf("cross-tenant redemption must be CAPTCHA_INVALID, got %v", err)
			}

			rearm(t, store, ch.ID, tc.scope("t_a"), raw)
			if err := gate.Check(ctxA, adm, nil, in); err != nil {
				t.Fatalf("same-tenant correct answer must pass: %v", err)
			}
		})
	}
}

// 跨子类型重放：slide 挑战在租户改成 rotate 后必须失效。
// 提交角度 355 是关键——修复前 slide 答案被解成 rotateAnswer{Angle:0}，
// rotate.Validate(355, 0, 10) 返回 true，构成零成本绕过。
func TestCheckRejectsSlideAnswerVerifiedAsRotate(t *testing.T) {
	store := captcha.NewMemoryStore()
	gate := captcha.NewGate(store)
	ctx := tenantCtx("t_a")

	ch, err := gate.Issue(ctx, admittedBehavior("slide"), captcha.KindBehavior)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := store.Take(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	rearm(t, store, ch.ID, slideScope("t_a"), raw)

	err = gate.Check(ctx, admittedBehavior("rotate"), nil, captcha.Input{ID: ch.ID, Angle: 355})
	if !isValidation(err) {
		t.Fatalf("slide record must not be verified as rotate, got %v", err)
	}
}

// 记录里的答案不是本子类型的载荷（零值解包路径）：即使提交 (0,0) 也必须失败。
// 修复前 slide.Validate(0, 0, 0, 0, 12) 返回 true。
func TestCheckRejectsForeignAnswerPayloadForSlide(t *testing.T) {
	ctx := tenantCtx("t_a")
	for name, raw := range map[string]string{
		"empty object":        `{}`,
		"rotate payload":      `{"angle":90}`,
		"click payload":       `{"points":[{"x":10,"y":10,"w":40,"h":40}]}`,
		"zero geometry":       `{"x":0,"y":0,"width":0,"height":0}`,
		"missing geometry":    `{"x":40,"y":60}`,
		"unknown extra field": `{"x":40,"y":60,"width":40,"height":40,"angle":90}`,
	} {
		t.Run(name, func(t *testing.T) {
			store := captcha.NewMemoryStore()
			gate := captcha.NewGate(store)
			const id = "cap"
			rearm(t, store, id, slideScope("t_a"), raw)

			for _, in := range []captcha.Input{
				{ID: id}, // 零答案：AUTH-01 的零解题
				{ID: id, X: 0, Y: 0},
			} {
				if err := gate.Check(ctx, admittedBehavior("slide"), nil, in); !isValidation(err) {
					t.Fatalf("%+v must be CAPTCHA_INVALID, got %v", in, err)
				}
			}
		})
	}
}

// 记录里的答案不是本子类型的载荷：rotate 挑战提交 355 度必须失败。
// 修复前 rotateAnswer.Angle 的零值让 355 + 0 ≈ 360 成立。
func TestCheckRejectsForeignAnswerPayloadForRotate(t *testing.T) {
	ctx := tenantCtx("t_a")
	for name, raw := range map[string]string{
		"empty object":  `{}`,
		"slide payload": `{"x":40,"y":60,"width":40,"height":40}`,
		"out of range":  `{"angle":400}`,
	} {
		t.Run(name, func(t *testing.T) {
			store := captcha.NewMemoryStore()
			gate := captcha.NewGate(store)
			const id = "cap"
			rearm(t, store, id, rotateScope("t_a"), raw)
			if err := gate.Check(ctx, admittedBehavior("rotate"), nil,
				captcha.Input{ID: id, Angle: 355}); !isValidation(err) {
				t.Fatalf("foreign rotate answer must be CAPTCHA_INVALID, got %v", err)
			}
		})
	}
}

// 子类型校验不影响正常路径：三种行为验证码的正确答案仍然通过。
func TestBindingKeepsValidAnswersWorking(t *testing.T) {
	for _, behavior := range []captcha.BehaviorType{
		captcha.BehaviorClick, captcha.BehaviorSlide, captcha.BehaviorRotate,
	} {
		t.Run(string(behavior), func(t *testing.T) {
			store := captcha.NewMemoryStore()
			gate := captcha.NewGate(store)
			ctx := tenantCtx("t_a")
			adm := admittedBehavior(string(behavior))

			ch, err := gate.Issue(ctx, adm, captcha.KindBehavior)
			if err != nil {
				t.Fatal(err)
			}
			scope, raw, err := store.Take(ctx, ch.ID)
			if err != nil {
				t.Fatal(err)
			}
			in := correctAnswer(t, behavior, raw)
			in.ID = ch.ID
			rearm(t, store, ch.ID, scope, raw)
			if err := gate.Check(ctx, adm, nil, in); err != nil {
				t.Fatalf("correct %s answer must pass: %v", behavior, err)
			}
		})
	}
}

// correctAnswer 从服务端答案构造前端应提交的正确答案。
func correctAnswer(t *testing.T, behavior captcha.BehaviorType, raw string) captcha.Input {
	t.Helper()
	switch behavior {
	case captcha.BehaviorSlide:
		var a struct{ X, Y int }
		if err := json.Unmarshal([]byte(raw), &a); err != nil {
			t.Fatal(err)
		}
		return captcha.Input{X: a.X, Y: a.Y}
	case captcha.BehaviorRotate:
		var a struct{ Angle int }
		if err := json.Unmarshal([]byte(raw), &a); err != nil {
			t.Fatal(err)
		}
		return captcha.Input{Angle: (360 - a.Angle) % 360}
	default:
		var a struct {
			Points []struct{ X, Y int } `json:"points"`
		}
		if err := json.Unmarshal([]byte(raw), &a); err != nil || len(a.Points) == 0 {
			t.Fatalf("decode click answer: %v", err)
		}
		points := make([]captcha.Point, 0, len(a.Points))
		for _, p := range a.Points {
			points = append(points, captcha.Point{X: p.X, Y: p.Y})
		}
		return captcha.Input{Points: points}
	}
}

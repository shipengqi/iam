package captcha

import "testing"

// 答案解码是 AUTH-01 的根因所在，这里直接测三个 verify 函数的判定边界：
// 未知字段即类型不符；每种答案必须自证完整；零值答案一律判负。
// 这些用例都不依赖存储与生成器，可以精确锁定「零解」路径。

func TestVerifySlideRejectsZeroValueAnswers(t *testing.T) {
	// slide.Validate(0, 0, 0, 0, 12) == true：目标与提交都为 0,0 时容差判定通过。
	// 所以宽高缺失的答案必须在进入容差判定之前就被拒绝。
	for name, raw := range map[string]string{
		"empty object":        `{}`,
		"zero geometry":       `{"x":0,"y":0,"width":0,"height":0}`,
		"negative geometry":   `{"x":0,"y":0,"width":-40,"height":-40}`,
		"missing geometry":    `{"x":40,"y":60}`,
		"rotate payload":      `{"angle":90}`,
		"click payload":       `{"points":[{"x":0,"y":0,"w":40,"h":40}]}`,
		"unknown extra field": `{"x":40,"y":60,"width":40,"height":40,"angle":90}`,
	} {
		t.Run(name, func(t *testing.T) {
			ok, _ := verifySlide(raw, Input{})
			if ok {
				t.Fatalf("%s must not verify, raw = %s", name, raw)
			}
		})
	}
}

func TestVerifySlideAcceptsCorrectPosition(t *testing.T) {
	const raw = `{"x":40,"y":60,"width":40,"height":40}`
	if ok, err := verifySlide(raw, Input{X: 40, Y: 60}); err != nil || !ok {
		t.Fatalf("correct position = %v/%v", ok, err)
	}
	if ok, _ := verifySlide(raw, Input{X: 40 + slidePadding*2 + 1, Y: 60}); ok {
		t.Fatal("position outside padding must fail")
	}
	if ok, _ := verifySlide(raw, Input{X: -1, Y: 60}); ok {
		t.Fatal("negative coordinate must fail")
	}
}

func TestVerifyRotateRejectsMissingAngle(t *testing.T) {
	// rotate.Validate(355, 0, 10) == true：dAngle 的零值让 355 度「转正」。
	// 缺 angle 字段的答案必须先被判负。
	for name, raw := range map[string]string{
		"empty object":      `{}`,
		"slide payload":     `{"x":40,"y":60,"width":40,"height":40}`,
		"unknown extra":     `{"angle":45,"x":1}`,
		"out of range high": `{"angle":360}`,
		"out of range low":  `{"angle":-1}`,
	} {
		t.Run(name, func(t *testing.T) {
			if ok, _ := verifyRotate(raw, Input{Angle: 355}); ok {
				t.Fatalf("%s must not verify, raw = %s", name, raw)
			}
		})
	}
}

func TestVerifyRotateAcceptsCorrectAngle(t *testing.T) {
	const raw = `{"angle":45}`
	if ok, err := verifyRotate(raw, Input{Angle: 315}); err != nil || !ok {
		t.Fatalf("correct angle = %v/%v", ok, err)
	}
	if ok, _ := verifyRotate(raw, Input{Angle: 90}); ok {
		t.Fatal("wrong angle must fail")
	}
	if ok, _ := verifyRotate(`{"angle":0}`, Input{Angle: 0}); ok {
		// 0 + 0 = 0，距离 360 超出容差：0 度目标是合法的，但 0 度提交不是它的答案。
		t.Fatal("0 target with 0 submission must fail")
	}
	if ok, err := verifyRotate(`{"angle":0}`, Input{Angle: 355}); err != nil || !ok {
		t.Fatalf("0-degree target answered with 355 = %v/%v", ok, err)
	}
}

func TestVerifyClickRejectsIncompleteAnswers(t *testing.T) {
	in := Input{Points: []Point{{X: 10, Y: 10}}}
	for name, raw := range map[string]string{
		"empty points":  `{"points":[]}`,
		"zero area":     `{"points":[{"x":10,"y":10,"w":0,"h":0}]}`,
		"slide payload": `{"x":10,"y":10,"width":40,"height":40}`,
		"unknown extra": `{"points":[{"x":10,"y":10,"w":40,"h":40}],"angle":90}`,
	} {
		t.Run(name, func(t *testing.T) {
			if ok, _ := verifyClick(raw, in); ok {
				t.Fatalf("%s must not verify, raw = %s", name, raw)
			}
		})
	}
	if ok, err := verifyClick(`{"points":[{"x":10,"y":10,"w":40,"h":40}]}`, in); err != nil || !ok {
		t.Fatalf("correct click = %v/%v", ok, err)
	}
	// 没有提交任何坐标时不能把左上角目标误判为成功。
	if ok, _ := verifyClick(`{"points":[{"x":0,"y":0,"w":40,"h":40}]}`, Input{}); ok {
		t.Fatal("empty submission must fail even if target is at origin")
	}
}

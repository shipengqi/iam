package captcha

import (
	"context"
	"encoding/json"
	"image"
	"image/color"
	"image/draw"
	"math"

	"github.com/wenlng/go-captcha/v2/rotate"
)

const (
	rotateImageSize = 220
	// rotatePadding 是旋转角度容差（度），模块内部常量，不开放配置。
	rotatePadding = 10
)

// rotateAnswer 是旋转验证码的服务端答案：目标旋转角度（顺时针）。
// 用指针区分「没有 angle 字段」与「angle 恰好是 0 度」：前者是别的子类型的
// 载荷，零值解包后会让 rotate.Validate(355, 0, 10) 通过。
type rotateAnswer struct {
	Angle *int `json:"angle"`
}

// rotateIssuer 是 Gate 内部的旋转实现。资源在构造期准备一次。
type rotateIssuer struct {
	builder rotate.Builder
	store   Store
}

func newRotateIssuer(store Store) *rotateIssuer {
	builder := rotate.NewBuilder(rotate.WithImageSquareSize(rotateImageSize))
	builder.SetResources(rotate.WithImages([]image.Image{generatedRotateBackground()}))
	return &rotateIssuer{builder: builder, store: store}
}

func (g *rotateIssuer) issue(ctx context.Context, p issuePolicy, tenantID string) (*Challenge, error) {
	data, err := g.builder.Make().Generate()
	if err != nil {
		return nil, err
	}
	block := data.GetData()
	master, err := data.GetMasterImage().ToBase64Data()
	if err != nil {
		return nil, err
	}
	thumb, err := data.GetThumbImage().ToBase64Data()
	if err != nil {
		return nil, err
	}
	answerJSON, err := json.Marshal(rotateAnswer{Angle: &block.Angle})
	if err != nil {
		return nil, err
	}
	id, err := randomID()
	if err != nil {
		return nil, err
	}
	scope := Scope{TenantID: tenantID, Kind: KindBehavior, Behavior: BehaviorRotate}
	if err := g.store.Save(ctx, id, scope, string(answerJSON), p.ttl); err != nil {
		return nil, err
	}
	return &Challenge{
		ID: id, Kind: KindBehavior, Behavior: BehaviorRotate,
		Image: master, Thumb: thumb,
		Width: rotateImageSize, Height: rotateImageSize,
		Prompt: "旋转图片至正确方向", ExpiresIn: int(p.ttl.Seconds()),
	}, nil
}

// verifyRotate 校验旋转答案。前端提交「用户旋转了多少度」（顺时针 0-359），
// 服务端存目标角度 dAngle，库语义为 userAngle + dAngle ≈ 360。
// 答案缺 angle 字段（别的子类型的载荷）直接判负，不把零值当 0 度目标。
func verifyRotate(raw string, in Input) (bool, error) {
	a, err := decodeAnswer[rotateAnswer](raw)
	if err != nil {
		return false, err
	}
	if a.Angle == nil || *a.Angle < 0 || *a.Angle > 359 {
		return false, nil
	}
	if in.Angle < 0 || in.Angle > 359 {
		return false, nil
	}
	return rotate.Validate(in.Angle, *a.Angle, rotatePadding), nil
}

// generatedRotateBackground 生成带明确方向（箭头 + 钟面刻度）的背景图。
// 纯渐变无法判断「转正」，必须有不对称图案。
func generatedRotateBackground() image.Image {
	const size = rotateImageSize
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	draw.Draw(img, img.Bounds(), &image.Uniform{color.RGBA{R: 226, G: 234, B: 244, A: 255}}, image.Point{}, draw.Src)
	cx, cy := float64(size)/2, float64(size)/2

	// 外圈 + 12 个刻度，其中 12 点方向刻度最长，形成方向锚点。
	strokeCircle(img, cx, cy, 92, color.RGBA{R: 90, G: 112, B: 148, A: 255}, 2)
	for i := 0; i < 12; i++ {
		angle := float64(i) * math.Pi / 6
		inner, outer := 78.0, 88.0
		if i == 0 {
			inner = 68
		}
		strokeLine(img,
			cx+inner*math.Sin(angle), cy-inner*math.Cos(angle),
			cx+outer*math.Sin(angle), cy-outer*math.Cos(angle),
			color.RGBA{R: 60, G: 84, B: 124, A: 255}, 3)
	}

	// 指向右方的箭头： shaft + 三角头，非对称且方向明确。
	strokeLine(img, cx-58, cy, cx+34, cy, color.RGBA{R: 208, G: 70, B: 60, A: 255}, 12)
	for dy := -30; dy <= 30; dy++ {
		w := int(math.Round(30 * (1 - math.Abs(float64(dy))/31)))
		for dx := 0; dx <= w; dx++ {
			setPx(img, int(cx)+32+dx, int(cy)+dy, color.RGBA{R: 208, G: 70, B: 60, A: 255})
		}
	}
	// 左端加一个小圆点，进一步打破左右对称。
	fillCircle(img, cx-58, cy, 9, color.RGBA{R: 52, G: 84, B: 132, A: 255})
	return img
}

func setPx(img *image.RGBA, x, y int, c color.RGBA) {
	if x >= 0 && y >= 0 && x < img.Bounds().Dx() && y < img.Bounds().Dy() {
		img.Set(x, y, c)
	}
}

func fillCircle(img *image.RGBA, cx, cy float64, r float64, c color.RGBA) {
	for y := int(cy - r); y <= int(cy+r); y++ {
		for x := int(cx - r); x <= int(cx+r); x++ {
			dx, dy := float64(x)-cx, float64(y)-cy
			if dx*dx+dy*dy <= r*r {
				setPx(img, x, y, c)
			}
		}
	}
}

func strokeCircle(img *image.RGBA, cx, cy, r float64, c color.RGBA, width int) {
	steps := 720
	for i := 0; i < steps; i++ {
		a := 2 * math.Pi * float64(i) / float64(steps)
		x, y := cx+r*math.Cos(a), cy+r*math.Sin(a)
		for dy := -width / 2; dy <= width/2; dy++ {
			for dx := -width / 2; dx <= width/2; dx++ {
				setPx(img, int(x)+dx, int(y)+dy, c)
			}
		}
	}
}

func strokeLine(img *image.RGBA, x0, y0, x1, y1 float64, c color.RGBA, width int) {
	steps := int(math.Max(math.Abs(x1-x0), math.Abs(y1-y0))) + 1
	for i := 0; i <= steps; i++ {
		t := float64(i) / float64(steps)
		x, y := x0+(x1-x0)*t, y0+(y1-y0)*t
		for dy := -width / 2; dy <= width/2; dy++ {
			for dx := -width / 2; dx <= width/2; dx++ {
				setPx(img, int(x)+dx, int(y)+dy, c)
			}
		}
	}
}

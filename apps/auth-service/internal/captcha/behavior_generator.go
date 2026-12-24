package captcha

import (
	"context"
	"encoding/json"
	"image"
	"image/color"
	"image/draw"

	capv2 "github.com/wenlng/go-captcha/v2"
	"github.com/wenlng/go-captcha/v2/base/option"
	"github.com/wenlng/go-captcha/v2/click"
)

// coordinateAnswer 是点选验证码的服务端答案：目标点坐标与允许区域。
type coordinateAnswer struct {
	Points []clickPoint `json:"points"`
}
type clickPoint struct {
	X int `json:"x"`
	Y int `json:"y"`
	W int `json:"w"`
	H int `json:"h"`
}

// valid 报告答案是否自证完整：至少一个目标点，且每个点都有正的允许区域。
// 缺区域（w/h 为零）的点无法定义命中范围，只能判负。
func (a coordinateAnswer) valid() bool {
	if len(a.Points) == 0 {
		return false
	}
	for _, p := range a.Points {
		if p.W <= 0 || p.H <= 0 {
			return false
		}
	}
	return true
}

// clickIssuer 是 Gate 内部的点选行为实现：生成点选挑战 + 坐标答案落库。
// 共享的生成资源在构造期准备一次，每次 issue 只构造 driver 并生成。
type clickIssuer struct {
	builder click.Builder
	store   Store
}

func newClickIssuer(store Store) *clickIssuer {
	builder := capv2.NewClickBuilder(
		click.WithRangeLen(option.RangeVal{Min: 3, Max: 4}),
		click.WithRangeVerifyLen(option.RangeVal{Min: 2, Max: 3}),
	)
	// 用代码生成资源，避免打包字体/图片文件（私有化部署友好）。
	builder.SetResources(
		click.WithBackgrounds([]image.Image{generatedBackground()}),
		click.WithShapes(generatedShapes()),
	)
	return &clickIssuer{builder: builder, store: store}
}

// generatedBackground 生成渐变噪点背景图（无需外部文件），300x160。
func generatedBackground() image.Image {
	const w, h = 300, 160
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			c := color.RGBA{
				R: uint8(200 + (x*37+y*13)%50),
				G: uint8(200 + (x*17+y*29)%50),
				B: uint8(220 + (x*11+y*7)%35),
				A: 255,
			}
			img.Set(x, y, c)
		}
	}
	return img
}

// generatedShapes 生成几何形状资源（圆形/方形/三角），供点选验证码使用。
func generatedShapes() map[string]image.Image {
	shapes := map[string]image.Image{}
	// 圆形
	circle := image.NewRGBA(image.Rect(0, 0, 40, 40))
	draw.Draw(circle, circle.Bounds(), &image.Uniform{color.RGBA{R: 220, G: 60, B: 60, A: 255}}, image.Point{}, draw.Src)
	for y := 0; y < 40; y++ {
		for x := 0; x < 40; x++ {
			dx, dy := x-20, y-20
			if dx*dx+dy*dy > 380 {
				circle.Set(x, y, color.RGBA{0, 0, 0, 0})
			}
		}
	}
	shapes["circle"] = circle
	// 方形
	square := image.NewRGBA(image.Rect(0, 0, 40, 40))
	draw.Draw(square, image.Rect(4, 4, 36, 36), &image.Uniform{color.RGBA{R: 60, G: 120, B: 220, A: 255}}, image.Point{}, draw.Src)
	shapes["square"] = square
	// 菱形
	diamond := image.NewRGBA(image.Rect(0, 0, 40, 40))
	for y := 0; y < 40; y++ {
		for x := 0; x < 40; x++ {
			if abs(x-20)+abs(y-20) <= 18 {
				diamond.Set(x, y, color.RGBA{R: 60, G: 180, B: 100, A: 255})
			}
		}
	}
	shapes["diamond"] = diamond
	// 三角形
	triangle := image.NewRGBA(image.Rect(0, 0, 40, 40))
	for y := 0; y < 40; y++ {
		for x := 0; x < 40; x++ {
			inside := y >= 4 && y <= 36 && abs(x-20) <= (36-y)*20/32
			if inside {
				triangle.Set(x, y, color.RGBA{R: 230, G: 170, B: 40, A: 255})
			}
		}
	}
	shapes["triangle"] = triangle
	// 圆环
	ring := image.NewRGBA(image.Rect(0, 0, 40, 40))
	for y := 0; y < 40; y++ {
		for x := 0; x < 40; x++ {
			dx, dy := x-20, y-20
			d2 := dx*dx + dy*dy
			if d2 <= 360 && d2 >= 170 {
				ring.Set(x, y, color.RGBA{R: 150, G: 90, B: 220, A: 255})
			}
		}
	}
	shapes["ring"] = ring
	return shapes
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

func (g *clickIssuer) issue(ctx context.Context, p issuePolicy, tenantID string) (*Challenge, error) {
	data, err := g.builder.MakeShape().Generate()
	if err != nil {
		return nil, err
	}
	master, err := data.GetMasterImage().ToBase64Data()
	if err != nil {
		return nil, err
	}
	thumb, err := data.GetThumbImage().ToBase64Data()
	if err != nil {
		return nil, err
	}

	// 提取目标点坐标（答案存服务端，不下发）
	answer := coordinateAnswer{}
	for _, dot := range data.GetData() {
		answer.Points = append(answer.Points, clickPoint{
			X: dot.X, Y: dot.Y, W: dot.Width, H: dot.Height,
		})
	}
	answerJSON, err := json.Marshal(answer)
	if err != nil {
		return nil, err
	}
	id, err := randomID()
	if err != nil {
		return nil, err
	}
	scope := Scope{TenantID: tenantID, Kind: KindBehavior, Behavior: BehaviorClick}
	if err := g.store.Save(ctx, id, scope, string(answerJSON), p.ttl); err != nil {
		return nil, err
	}
	return &Challenge{
		ID: id, Kind: KindBehavior, Behavior: BehaviorClick,
		Image: master, Thumb: thumb,
		Width: 300, Height: 160,
		Prompt: "请依次点击图片中的图标", ExpiresIn: int(p.ttl.Seconds()),
	}, nil
}

// verifyClick 校验点选答案（容差 15px），只有 Gate.Check 调用。
// 官方示例的语义：用户依次点击全部目标，坐标按点击顺序提交，逐个校验。
// Points 为空时兼容旧的单坐标 wire（只校验第一个目标）。
func verifyClick(raw string, in Input) (bool, error) {
	// 未提交坐标（只有 text/angle）不是点选答案。显式拒绝，避免目标点
	// 恰好落在左上角容差内时把降级提交误判为成功。
	if len(in.Points) == 0 && in.X == 0 && in.Y == 0 {
		return false, nil
	}
	answer, err := decodeAnswer[coordinateAnswer](raw)
	if err != nil {
		return false, err
	}
	if !answer.valid() {
		return false, nil
	}
	const padding = 15
	if len(in.Points) > 0 {
		if len(in.Points) != len(answer.Points) {
			return false, nil
		}
		for i, p := range answer.Points {
			got := in.Points[i]
			if !click.Validate(got.X, got.Y, p.X-p.W/2, p.Y-p.H/2, p.W, p.H, padding) {
				return false, nil
			}
		}
		return true, nil
	}
	// 多目标点选绝不能只传单个 (x, y) 绕过剩余目标点。
	if len(answer.Points) != 1 {
		return false, nil
	}
	p := answer.Points[0]
	return click.Validate(in.X, in.Y, p.X-p.W/2, p.Y-p.H/2, p.W, p.H, padding), nil
}

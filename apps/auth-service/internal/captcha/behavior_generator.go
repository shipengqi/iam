package captcha

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/draw"
	"time"

	capv2 "github.com/wenlng/go-captcha/v2"
	"github.com/wenlng/go-captcha/v2/base/option"
	"github.com/wenlng/go-captcha/v2/click"
)

// CoordinateAnswer 是行为验证码的服务端答案：目标点坐标与允许区域。
type CoordinateAnswer struct {
	Points []ClickPoint `json:"points"`
}
type ClickPoint struct {
	X int `json:"x"`
	Y int `json:"y"`
	W int `json:"w"`
	H int `json:"h"`
}

// BehaviorGenerator 用 wenlng/go-captcha 生成点选行为验证码（Apache-2.0）。
type BehaviorGenerator struct {
	builder click.Builder
	store   Store
	ttl     time.Duration
}

func NewBehaviorGenerator(store Store, ttl time.Duration) *BehaviorGenerator {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	builder := capv2.NewClickBuilder(
		click.WithRangeLen(option.RangeVal{Min: 1, Max: 2}),
	)
	// 用代码生成资源，避免打包字体/图片文件（私有化部署友好）。
	builder.SetResources(
		click.WithBackgrounds([]image.Image{generatedBackground()}),
		click.WithShapes(generatedShapes()),
	)
	return &BehaviorGenerator{
		builder: builder,
		store:   store,
		ttl:     ttl,
	}
}

// generatedBackground 生成渐变噪点背景图（无需外部文件）。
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
	return shapes
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

func (g *BehaviorGenerator) Generate() (*Challenge, error) {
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
	answer := CoordinateAnswer{}
	for _, dot := range data.GetData() {
		answer.Points = append(answer.Points, ClickPoint{
			X: dot.X, Y: dot.Y, W: dot.Width, H: dot.Height,
		})
	}
	answerJSON, err := json.Marshal(answer)
	if err != nil {
		return nil, err
	}
	id := randomID()
	if err := g.store.Save(context.Background(), id, string(answerJSON), g.ttl); err != nil {
		return nil, err
	}
	return &Challenge{
		ID: id, Mode: ModeBehavior,
		Image: master, Thumb: thumb,
		Prompt: "请依次点击图片中的目标", ExpiresIn: int(g.ttl.Seconds()),
	}, nil
}

// Verify 校验用户点击坐标是否落在目标区域内（容差 15px）。
func (g *BehaviorGenerator) Verify(id string, x, y int) (bool, error) {
	stored, err := g.store.VerifyWithValue(context.Background(), id)
	if err != nil {
		return false, err
	}
	if stored == "" {
		return false, nil
	}
	return VerifyCoordinateAnswer(stored, x, y)
}

// VerifyCoordinateAnswer 校验坐标答案（供测试与内部复用）。
func VerifyCoordinateAnswer(answerJSON string, x, y int) (bool, error) {
	var answer CoordinateAnswer
	if err := json.Unmarshal([]byte(answerJSON), &answer); err != nil {
		return false, err
	}
	if len(answer.Points) == 0 {
		return false, errors.New("captcha: no target points")
	}
	// 多目标点：用户点击第一个目标即可（简化；生产可要求按顺序点击全部）
	p := answer.Points[0]
	const padding = 15
	return click.Validate(x, y, p.X-p.W/2, p.Y-p.H/2, p.W, p.H, padding), nil
}

func randomID() string {
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

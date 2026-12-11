package captcha

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"image"
	"image/color"

	"github.com/wenlng/go-captcha/v2/base/option"
	"github.com/wenlng/go-captcha/v2/slide"
)

const (
	slideImageWidth  = 300
	slideImageHeight = 160
	// slidePadding 是拼图块位置的容差（像素），模块内部常量，不开放配置。
	slidePadding = 12
)

// slideAnswer 是滑动拼图的服务端答案：目标块左上角坐标与尺寸。
type slideAnswer struct {
	X      int `json:"x"`
	Y      int `json:"y"`
	Width  int `json:"width"`
	Height int `json:"height"`
}

// valid 报告答案是否自证完整。宽高缺失意味着这条记录不是滑动拼图答案
// （零值解包），必须判负：slide.Validate 在目标与提交都为 0,0 时返回 true。
func (a slideAnswer) valid() bool { return a.Width > 0 && a.Height > 0 }

// slideIssuer 是 Gate 内部的滑动拼图实现。共享资源在构造期准备一次。
type slideIssuer struct {
	builder slide.Builder
	store   Store
}

func newSlideIssuer(store Store) *slideIssuer {
	builder := slide.NewBuilder(
		slide.WithImageSize(option.Size{Width: slideImageWidth, Height: slideImageHeight}),
		// 固定从左侧起拖、关闭垂直随机：前端只需水平拖动。
		slide.WithRangeDeadZoneDirections([]slide.DeadZoneDirectionType{slide.DeadZoneDirectionTypeLeft}),
		slide.WithEnableGraphVerticalRandom(false),
	)
	builder.SetResources(
		slide.WithBackgrounds([]image.Image{generatedSlideBackground()}),
		slide.WithGraphImages([]*slide.GraphImage{generatedSlideGraph()}),
	)
	return &slideIssuer{builder: builder, store: store}
}

func (g *slideIssuer) issue(ctx context.Context, p issuePolicy, tenantID string) (*Challenge, error) {
	data, err := g.builder.Make().Generate()
	if err != nil {
		return nil, err
	}
	block := data.GetData()
	master, err := data.GetMasterImage().ToBase64Data()
	if err != nil {
		return nil, err
	}
	tile, err := data.GetTileImage().ToBase64Data()
	if err != nil {
		return nil, err
	}
	answerJSON, err := json.Marshal(slideAnswer{
		X: block.X, Y: block.Y, Width: block.Width, Height: block.Height,
	})
	if err != nil {
		return nil, err
	}
	id, err := randomID()
	if err != nil {
		return nil, err
	}
	scope := Scope{TenantID: tenantID, Kind: KindBehavior, Behavior: BehaviorSlide}
	if err := g.store.Save(ctx, id, scope, string(answerJSON), p.ttl); err != nil {
		return nil, err
	}
	return &Challenge{
		ID: id, Kind: KindBehavior, Behavior: BehaviorSlide,
		Image: master, Thumb: tile,
		TileY: block.Y, Width: slideImageWidth, Height: slideImageHeight,
		Prompt: "拖动滑块完成拼图", ExpiresIn: int(p.ttl.Seconds()),
	}, nil
}

// verifySlide 校验滑动拼图答案：x 是拼图块最终左边缘，y 固定在 tile_y。
// 答案不自证完整（宽高缺失）或提交为负坐标都直接判负，不进入容差判定。
func verifySlide(raw string, in Input) (bool, error) {
	a, err := decodeAnswer[slideAnswer](raw)
	if err != nil {
		return false, err
	}
	if !a.valid() {
		return false, nil
	}
	if in.X < 0 || in.Y < 0 {
		return false, nil
	}
	return slide.Validate(in.X, in.Y, a.X, a.Y, slidePadding), nil
}

// generatedSlideBackground 生成 300x160 的斜纹背景，拼图缺口有明显纹理可辨。
func generatedSlideBackground() image.Image {
	img := image.NewRGBA(image.Rect(0, 0, slideImageWidth, slideImageHeight))
	for y := 0; y < slideImageHeight; y++ {
		for x := 0; x < slideImageWidth; x++ {
			stripe := (x/14 + y/14) % 2
			c := color.RGBA{R: 200, G: 214, B: 232, A: 255}
			if stripe == 0 {
				c = color.RGBA{R: 232, G: 238, B: 246, A: 255}
			}
			img.Set(x, y, c)
		}
	}
	return img
}

// generatedSlideGraph 用代码画圆角方块：overlay 彩色、shadow 黑色半透明偏移、
// mask 白色图形 + 透明背景。避免打包外部图片资源。
func generatedSlideGraph() *slide.GraphImage {
	const size = 100
	rounded := func(c color.RGBA, dx, dy int) *image.RGBA {
		img := image.NewRGBA(image.Rect(0, 0, size, size))
		const r = 18
		for y := 0; y < size; y++ {
			for x := 0; x < size; x++ {
				px, py := x-dx, y-dy
				if px < 0 || py < 0 || px >= size || py >= size {
					continue
				}
				// 圆角判定：四个角的圆心区域外不绘制。
				inCorner := false
				switch {
				case px < r && py < r:
					inCorner = (px-r)*(px-r)+(py-r)*(py-r) <= r*r
				case px >= size-r && py < r:
					inCorner = (px-(size-r-1))*(px-(size-r-1))+(py-r)*(py-r) <= r*r
				case px < r && py >= size-r:
					inCorner = (px-r)*(px-r)+(py-(size-r-1))*(py-(size-r-1)) <= r*r
				case px >= size-r && py >= size-r:
					inCorner = (px-(size-r-1))*(px-(size-r-1))+(py-(size-r-1))*(py-(size-r-1)) <= r*r
				default:
					inCorner = true
				}
				if inCorner {
					img.Set(x, y, c)
				}
			}
		}
		return img
	}
	overlay := rounded(color.RGBA{R: 255, G: 255, B: 255, A: 230}, 0, 0)
	// overlay 中央加一条深色斜线，让拼图块方向可辨。
	for i := 20; i < 80; i++ {
		overlay.Set(i, i, color.RGBA{R: 52, G: 84, B: 132, A: 230})
		overlay.Set(i+1, i, color.RGBA{R: 52, G: 84, B: 132, A: 230})
	}
	shadow := rounded(color.RGBA{R: 0, G: 0, B: 0, A: 90}, -4, 4)
	mask := rounded(color.RGBA{R: 255, G: 255, B: 255, A: 255}, 0, 0)
	return &slide.GraphImage{OverlayImage: overlay, ShadowImage: shadow, MaskImage: mask}
}

// randomID 为行为验证码生成全局唯一挑战 ID（与 image 库自己的 ID 空间隔离）。
func randomID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

package captcha

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	"sync"

	"github.com/wenlng/go-captcha-assets/resources/imagesv2"
	"github.com/wenlng/go-captcha-assets/resources/tiles"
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

type slideResources struct {
	backgrounds []image.Image
	graphs      []*slide.GraphImage
}

// 官方素材由依赖包内嵌进二进制；只解码一次，不读取文件或访问网络。
var loadSlideResources = sync.OnceValues(func() (*slideResources, error) {
	backgrounds, err := imagesv2.GetImages()
	if err != nil {
		return nil, fmt.Errorf("load slide backgrounds: %w", err)
	}
	tileImages, err := tiles.GetTiles()
	if err != nil {
		return nil, fmt.Errorf("load slide tiles: %w", err)
	}
	if len(backgrounds) == 0 || len(tileImages) == 0 {
		return nil, fmt.Errorf("empty slide resources")
	}
	graphs := make([]*slide.GraphImage, 0, len(tileImages))
	for _, tile := range tileImages {
		if tile == nil || tile.OverlayImage == nil || tile.ShadowImage == nil || tile.MaskImage == nil {
			return nil, fmt.Errorf("incomplete slide tile resources")
		}
		graphs = append(graphs, &slide.GraphImage{
			OverlayImage: tile.OverlayImage,
			ShadowImage:  tile.ShadowImage,
			MaskImage:    tile.MaskImage,
		})
	}
	return &slideResources{backgrounds: backgrounds, graphs: graphs}, nil
})

// slideIssuer 是 Gate 内部的滑动拼图实现。共享资源在构造期准备一次。
type slideIssuer struct {
	builder slide.Builder
	store   Store
	initErr error
}

func newSlideIssuer(store Store) *slideIssuer {
	resources, err := loadSlideResources()
	if err != nil {
		return &slideIssuer{store: store, initErr: err}
	}
	builder := slide.NewBuilder(
		slide.WithImageSize(option.Size{Width: slideImageWidth, Height: slideImageHeight}),
		// 固定从左侧起拖、关闭垂直随机：前端只需水平拖动。
		slide.WithRangeDeadZoneDirections([]slide.DeadZoneDirectionType{slide.DeadZoneDirectionTypeLeft}),
		slide.WithEnableGraphVerticalRandom(false),
	)
	builder.SetResources(
		slide.WithBackgrounds(resources.backgrounds),
		slide.WithGraphImages(resources.graphs),
	)
	return &slideIssuer{builder: builder, store: store}
}

func (g *slideIssuer) issue(ctx context.Context, p issuePolicy, tenantID string) (*Challenge, error) {
	// 素材加载失败不回退到自绘占位图，也不签发无法完成的挑战。
	if g.initErr != nil {
		return nil, g.initErr
	}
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

// randomID 为行为验证码生成全局唯一挑战 ID（与 image 库自己的 ID 空间隔离）。
func randomID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

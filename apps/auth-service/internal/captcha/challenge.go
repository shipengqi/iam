package captcha

// Mode 验证码类型，由租户配置选择。
type Mode string

const (
	ModeImage    Mode = "image"    // 传统字符图片（mojocn/base64Captcha）
	ModeBehavior Mode = "behavior" // 行为验证码（wenlng/go-captcha）
)

func ParseMode(s string) Mode {
	switch Mode(s) {
	case ModeBehavior:
		return ModeBehavior
	default:
		return ModeImage
	}
}

// BehaviorType 是行为验证码的子类型，同样只由租户配置选择。
// 零值/未知值归一为 click，兼容旧租户与旧客户端。
type BehaviorType string

const (
	BehaviorClick  BehaviorType = "click"  // 点选目标
	BehaviorSlide  BehaviorType = "slide"  // 滑动拼图
	BehaviorRotate BehaviorType = "rotate" // 旋转至正确方向
)

func ParseBehaviorType(s string) BehaviorType {
	switch BehaviorType(s) {
	case BehaviorSlide:
		return BehaviorSlide
	case BehaviorRotate:
		return BehaviorRotate
	default:
		return BehaviorClick
	}
}

// Challenge 是下发给前端的验证码挑战。
// 不同 Mode / Behavior 使用不同字段：
//   - image: Data 是 base64 PNG（含 data:image/png;base64, 前缀）
//   - behavior / click: Image/Thumb 是 base64 图片，Prompt 是提示文字
//   - behavior / slide: 额外带 TileY；Width/Height 是主图画布尺寸
//   - behavior / rotate: Image 是主图，Thumb 是旋转缩略图
// 答案（slide 的目标 X、rotate 的目标 Angle）绝不下发。
type Challenge struct {
	ID        string       `json:"id"`
	Mode      Mode         `json:"mode"`
	Behavior  BehaviorType `json:"behavior,omitempty"` // behavior 模式子类型
	Data      string       `json:"data,omitempty"`     // image 模式的图片
	Image     string       `json:"image,omitempty"`    // behavior 模式主图
	Thumb     string       `json:"thumb,omitempty"`    // behavior 模式缩略图
	TileY     int          `json:"tile_y,omitempty"`   // slide 拼图行
	Width     int          `json:"width,omitempty"`    // behavior 主图宽度
	Height    int          `json:"height,omitempty"`   // behavior 主图高度
	Prompt    string       `json:"prompt,omitempty"`   // behavior 模式提示
	ExpiresIn int          `json:"expires_in"`         // 秒
}

// Answer 是校验时提交的答案（契约镜像；实际入口是 Input）。
//   - image: Text 是用户输入的字符
//   - click/slide: X/Y 是用户提交坐标
//   - rotate: Angle 是用户旋转的角度（顺时针 0-359）
type Answer struct {
	Text  string `json:"text,omitempty"`
	X     int    `json:"x,omitempty"`
	Y     int    `json:"y,omitempty"`
	Angle int    `json:"angle,omitempty"`
}

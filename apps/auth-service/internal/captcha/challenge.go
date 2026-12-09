package captcha

// Kind 是验证码种类。签发时固化进挑战记录，校验时按记录分派，
// 请求体与查询参数都不参与种类决策（禁止跨类型降级）。
type Kind string

const (
	KindImage    Kind = "image"    // 传统字符图片
	KindBehavior Kind = "behavior" // 行为验证码（点选 / 滑动 / 旋转）
)

func ParseKind(s string) Kind {
	if Kind(s) == KindBehavior {
		return KindBehavior
	}
	return KindImage
}

// Mode / ParseMode 保留为 Kind 的别名，供仍在用旧术语的内部实现过渡使用；
// 权威名称与 wire 字段都是 Kind。
type Mode = Kind

const (
	ModeImage    = KindImage
	ModeBehavior = KindBehavior
)

func ParseMode(s string) Mode { return ParseKind(s) }

// BehaviorType 是行为验证码的子类型，只由租户配置选择。
// 零值/未知值归一为 click。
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
// 不同 Kind / Behavior 使用不同字段：
//   - image: Data 是 base64 PNG（含 data:image/png;base64, 前缀）
//   - behavior / click: Image/Thumb 是 base64 图片，Prompt 是提示文字
//   - behavior / slide: 额外带 TileY；Width/Height 是主图画布尺寸
//   - behavior / rotate: Image 是主图，Thumb 是旋转缩略图
// 答案（slide 的目标 X、rotate 的目标角度、click 的目标点）绝不下发。
type Challenge struct {
	ID        string       `json:"id"`
	Kind      Kind         `json:"kind"`
	Behavior  BehaviorType `json:"behavior,omitempty"`
	Data      string       `json:"data,omitempty"`
	Image     string       `json:"image,omitempty"`
	Thumb     string       `json:"thumb,omitempty"`
	TileY     int          `json:"tile_y,omitempty"`
	Width     int          `json:"width,omitempty"`
	Height    int          `json:"height,omitempty"`
	Prompt    string       `json:"prompt,omitempty"`
	ExpiresIn int          `json:"expires_in"`
}

// Answer 是校验时提交的答案（契约镜像；实际入口是 Input）。
type Answer struct {
	Text  string `json:"text,omitempty"`
	X     int    `json:"x,omitempty"`
	Y     int    `json:"y,omitempty"`
	Angle int    `json:"angle,omitempty"`
}

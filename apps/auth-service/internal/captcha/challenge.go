package captcha

// Mode 验证码类型，由租户配置选择。
type Mode string

const (
	ModeImage    Mode = "image"    // 传统字符图片（mojocn/base64Captcha）
	ModeBehavior Mode = "behavior" // 行为验证码：点选（wenlng/go-captcha）
)

func ParseMode(s string) Mode {
	switch Mode(s) {
	case ModeBehavior:
		return ModeBehavior
	default:
		return ModeImage
	}
}

// Challenge 是下发给前端的验证码挑战。
// 不同 Mode 使用不同字段：
//   - image: Data 是 base64 PNG（含 data:image/png;base64, 前缀）
//   - behavior: Image/Thumb 是 base64 图片，Prompt 是提示文字
type Challenge struct {
	ID       string `json:"id"`
	Mode     Mode   `json:"mode"`
	Data     string `json:"data,omitempty"`     // image 模式的图片
	Image    string `json:"image,omitempty"`    // behavior 模式主图
	Thumb    string `json:"thumb,omitempty"`    // behavior 模式缩略图
	Prompt   string `json:"prompt,omitempty"`   // behavior 模式提示
	ExpiresIn int   `json:"expires_in"`         // 秒
}

// Answer 是校验时提交的答案。
//   - image: Text 是用户输入的字符
//   - behavior: X/Y 是用户点击坐标
type Answer struct {
	Text string `json:"text,omitempty"`
	X    int    `json:"x,omitempty"`
	Y    int    `json:"y,omitempty"`
}

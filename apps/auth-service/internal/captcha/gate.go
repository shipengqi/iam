package captcha

import (
	"context"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// Input 是调用方提交的验证码答案。mode / behavior 都不在 Input 里：
// 校验方式只由已准入租户配置给出，请求体自带的 captcha_mode / behavior
// 仅作传输，不参与决策——否则租户配 behavior 时客户端可改以 image 答案绕过。
// Point 是点选验证码的一次点击坐标；Points 按用户点击顺序排列。
type Point struct {
	X int
	Y int
}

type Input struct {
	ID     string
	Text   string
	X      int
	Y      int
	Points []Point // click 多点有序答案；为空时回落单坐标 X/Y
	Angle  int     // rotate 答案：顺时针 0-359 度
}

// issuePolicy 是每次 Issue/Check 从权威配置读取出的内部策略快照。
// 它不是调用方接口；成员全部来自 adm.Config()，请求体永不参与。
type issuePolicy struct {
	mode     Mode
	behavior BehaviorType
	ttl      time.Duration
	image    imageDifficulty
}

// Gate 是验证码的唯一 module：两个操作——为已准入租户签发挑战、
// 按该租户的权威 mode/behavior 校验并消费答案。调用方交出 *Admission，
// 不交 mode 或 behavior；三种行为实现都是 module 内部 adapter。
type Gate struct {
	store  Store
	image  *imageIssuer
	click  *clickIssuer
	slide  *slideIssuer
	rotate *rotateIssuer
}

// NewGate 构造 module。store 与各 issuer 共享同一个存储 adapter。
func NewGate(store Store) *Gate {
	if store == nil {
		return &Gate{}
	}
	return &Gate{
		store:  store,
		image:  newImageIssuer(store),
		click:  newClickIssuer(store),
		slide:  newSlideIssuer(store),
		rotate: newRotateIssuer(store),
	}
}

// Issue 为已准入租户签发挑战。mode/behavior 只取 adm 的权威配置，
// 不接受调用方指定——因此不存在「先领 image 挑战再降级提交」的入口。
func (g *Gate) Issue(ctx context.Context, adm *tenantadmission.Admission) (*Challenge, error) {
	p, err := g.policyFrom(adm)
	if err != nil {
		return nil, err
	}
	switch p.mode {
	case ModeImage:
		return g.image.issue(ctx, p)
	}
	switch p.behavior {
	case BehaviorSlide:
		return g.slide.issue(ctx, p)
	case BehaviorRotate:
		return g.rotate.issue(ctx, p)
	default:
		return g.click.issue(ctx, p)
	}
}

// Check 按已准入租户的权威 mode/behavior 校验并消费挑战。
// 缺失/错误/过期/重放都是账号无关的 400；存储故障或未装配 module 是 503。
func (g *Gate) Check(ctx context.Context, adm *tenantadmission.Admission, in Input) error {
	p, err := g.policyFrom(adm)
	if err != nil {
		return err
	}
	in.ID = strings.TrimSpace(in.ID)
	if in.ID == "" {
		return invalidCaptcha()
	}
	if p.mode == ModeImage {
		ok, err := g.store.Verify(ctx, in.ID, in.Text)
		if err != nil {
			return storeError(err)
		}
		if !ok {
			return invalidCaptcha()
		}
		return nil
	}

	// 行为验证码：一次性取出答案原文，再按权威 behavior 解码校验。
	// 失败答案同样消费挑战（onetime.Take 已经消费）。
	raw, err := g.store.VerifyWithValue(ctx, in.ID)
	if err != nil {
		return storeError(err)
	}
	if raw == "" {
		return invalidCaptcha()
	}
	var ok bool
	switch p.behavior {
	case BehaviorSlide:
		ok, err = verifySlide(raw, in)
	case BehaviorRotate:
		ok, err = verifyRotate(raw, in)
	default:
		ok, err = verifyClick(raw, in)
	}
	if err != nil || !ok {
		return invalidCaptcha()
	}
	return nil
}

// policyFrom 是 mode / behavior / TTL / 难度的唯一读取点。adm 为 nil 属
// 装配/调用错误，fail-closed 返回 503，绝不猜测默认 mode（降级链入口）。
func (g *Gate) policyFrom(adm *tenantadmission.Admission) (issuePolicy, error) {
	if g == nil || g.store == nil || g.image == nil || g.click == nil || g.slide == nil || g.rotate == nil || adm == nil {
		return issuePolicy{}, captchaUnavailable("gate not configured")
	}
	auth := adm.Config().Auth
	ttl := time.Duration(auth.CaptchaTTLSeconds) * time.Second
	// 防御性 clamp：配置写入时已校验 60-600，这里再收一次，
	// 防止旧数据/手工改库让挑战长期有效。
	if ttl < 60*time.Second || ttl > 600*time.Second {
		ttl = DefaultTTL
	}
	return issuePolicy{
		mode:     ParseMode(auth.CaptchaMode),
		behavior: ParseBehaviorType(auth.CaptchaBehaviorType),
		ttl:      ttl,
		image:    imageDifficultyFor(auth.CaptchaImageDifficulty),
	}, nil
}

func invalidCaptcha() error {
	return response.NewAPIError(response.CodeValidation, "invalid or expired captcha", nil)
}

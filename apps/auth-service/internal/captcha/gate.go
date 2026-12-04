package captcha

import (
	"context"
	"strings"

	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// Input 是调用方提交的验证码答案。mode 不在 Input 里：
// 校验方式只由已准入租户配置给出，请求体自带的 captcha_mode 仅作传输，
// 不参与决策——否则租户配 behavior 时客户端可改以 image 答案绕过。
type Input struct {
	ID   string
	Text string
	X    int
	Y    int
}

// Gate 是验证码的唯一 module：两个操作——为已准入租户签发挑战、
// 按该租户的权威 mode 校验并消费答案。调用方交出 *Admission，不交 mode。
// image/behavior 差异、单次消费、存储故障分类全部隐藏在 interface 之下。
type Gate struct {
	store    Store
	image    *imageIssuer
	behavior *behaviorIssuer
}

// NewGate 构造 module。store 及两个 issuer 共享同一个存储 adapter。
func NewGate(store Store) *Gate {
	if store == nil {
		return &Gate{}
	}
	return &Gate{
		store:    store,
		image:    newImageIssuer(store, DefaultTTL),
		behavior: newBehaviorIssuer(store, DefaultTTL),
	}
}

// Issue 为已准入租户签发挑战。mode 只取 adm 的权威配置，
// 不接受调用方指定——因此不存在「先领 image 挑战再降级提交」的入口。
func (g *Gate) Issue(ctx context.Context, adm *tenantadmission.Admission) (*Challenge, error) {
	mode, err := g.authoritativeMode(adm)
	if err != nil {
		return nil, err
	}
	if mode == ModeBehavior {
		return g.behavior.issue(ctx)
	}
	return g.image.issue(ctx)
}

// Check 按已准入租户的权威 mode 校验并消费挑战。
// 缺失/错误/过期/重放都是账号无关的 400；存储故障或未装配 module 是 503。
func (g *Gate) Check(ctx context.Context, adm *tenantadmission.Admission, in Input) error {
	mode, err := g.authoritativeMode(adm)
	if err != nil {
		return err
	}
	in.ID = strings.TrimSpace(in.ID)
	if in.ID == "" {
		return invalidCaptcha()
	}
	if mode == ModeBehavior {
		raw, err := g.store.VerifyWithValue(ctx, in.ID)
		if err != nil {
			return storeError(err)
		}
		if raw == "" {
			return invalidCaptcha()
		}
		ok, err := verifyCoordinateAnswer(raw, in.X, in.Y)
		if err != nil || !ok {
			return invalidCaptcha()
		}
		return nil
	}
	ok, err := g.store.Verify(ctx, in.ID, in.Text)
	if err != nil {
		return storeError(err)
	}
	if !ok {
		return invalidCaptcha()
	}
	return nil
}

// authoritativeMode 是 mode 的唯一读取点。adm 为 nil 属装配/调用错误，
// fail-closed 返回 503，绝不猜测默认 mode（那是降级链的入口）。
func (g *Gate) authoritativeMode(adm *tenantadmission.Admission) (Mode, error) {
	if g == nil || g.store == nil || g.image == nil || g.behavior == nil || adm == nil {
		return "", captchaUnavailable("gate not configured")
	}
	return ParseMode(adm.Config().Auth.CaptchaMode), nil
}

func invalidCaptcha() error {
	return response.NewAPIError(response.CodeValidation, "invalid or expired captcha", nil)
}

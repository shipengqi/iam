package captcha

import (
	"context"
	"errors"
	"strings"

	"github.com/iam-platform/iam/packages/go/platform/response"
)

// Input 是调用方提交的验证码答案；mode 由权威租户配置给出，
// 不接受请求体自带 mode 来决定校验方式，防止降级绕过行为验证码。
type Input struct {
	ID   string
	Text string
	X    int
	Y    int
}

// Gate 是验证码校验的唯一深模块：隐藏 image/behavior 差异、单次消费和
// 存储故障分类，调用方只看到一个 Check。
type Gate struct {
	store Store
}

func NewGate(store Store) *Gate { return &Gate{store: store} }

// Check 校验并消费挑战。缺失/错误/过期/重放都是账号无关的 400；
// 存储故障是 503，不与「验证码不存在」混码。
func (g *Gate) Check(ctx context.Context, mode Mode, in Input) error {
	if g == nil || g.store == nil {
		return captchaUnavailable("gate not configured")
	}
	in.ID = strings.TrimSpace(in.ID)
	if in.ID == "" {
		return response.NewAPIError(response.CodeValidation, "captcha is required", nil)
	}
	invalid := func() error {
		return response.NewAPIError(response.CodeValidation, "invalid or expired captcha", nil)
	}
	if mode == ModeBehavior {
		raw, err := g.store.VerifyWithValue(ctx, in.ID)
		if err != nil {
			return storeError(err)
		}
		if raw == "" {
			return invalid()
		}
		ok, err := VerifyCoordinateAnswer(raw, in.X, in.Y)
		if err != nil || !ok {
			return invalid()
		}
		return nil
	}
	ok, err := g.store.Verify(ctx, in.ID, in.Text)
	if err != nil {
		return storeError(err)
	}
	if !ok {
		return invalid()
	}
	return nil
}

// storeError 把任意存储异常归一为 503；adapter 已经分类的 APIError 原样保留。
func storeError(err error) error {
	var apiErr *response.APIError
	if errors.As(err, &apiErr) {
		return err
	}
	return response.NewAPIError(response.CodeStateUnavailable, "captcha store temporarily unavailable", nil)
}

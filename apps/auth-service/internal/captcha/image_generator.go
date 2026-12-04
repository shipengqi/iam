package captcha

import (
	"context"
	"time"

	"github.com/mojocn/base64Captcha"
)

// imageIssuer 是 Gate 内部的 image 实现：生成字符图片并把答案存进 Store。
// 它不是调用方接口；调用方只见 Gate.Issue / Gate.Check。
type imageIssuer struct {
	captcha *base64Captcha.Captcha
	store   Store
	ttl     time.Duration
}

func newImageIssuer(store Store, ttl time.Duration) *imageIssuer {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	driver := base64Captcha.NewDriverString(
		40, 120, 6,
		base64Captcha.OptionShowHollowLine|base64Captcha.OptionShowSineLine,
		4, "23456789ABCDEFGHJKLMNPQRSTUVWXYZ", nil, nil, nil,
	)
	return &imageIssuer{
		captcha: base64Captcha.NewCaptcha(driver, base64Captcha.DefaultMemStore),
		store:   store,
		ttl:     ttl,
	}
}

// issue 生成字符图片验证码，答案存入 Store。
func (g *imageIssuer) issue(ctx context.Context) (*Challenge, error) {
	id, b64s, answer, err := g.captcha.Generate()
	if err != nil {
		return nil, err
	}
	if err := g.store.Save(ctx, id, answer, g.ttl); err != nil {
		return nil, err
	}
	return &Challenge{
		ID: id, Mode: ModeImage, Data: b64s, ExpiresIn: int(g.ttl.Seconds()),
	}, nil
}

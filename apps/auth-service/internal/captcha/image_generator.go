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
	// 保持原有 120x40 画布，避免改变登录页布局；字形统一用易读的
	// 无衬线体，去掉会盖住字符的粗干扰线和容易被误认成答案的噪点字符。
	const (
		width  = 120
		height = 40
	)
	driver := base64Captcha.NewDriverString(
		height, width, 0,
		0,
		4, "23456789ABCDEFGHJKLMNPQRSTUVWXYZ", nil, nil, []string{"wqy-microhei.ttc"},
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

package captcha

import (
	"context"

	"github.com/mojocn/base64Captcha"
)

// imageDifficulty 是 captcha 包内部的图形难度映射：domain 只校验枚举，
// 用户看到的是「低/中/高」，看不到 noiseCount / showLine。
type imageDifficulty struct{ length, noise, line int }

func imageDifficultyFor(v string) imageDifficulty {
	switch v {
	case "high":
		return imageDifficulty{6, 4, 1}
	case "medium":
		return imageDifficulty{5, 2, 0}
	default:
		return imageDifficulty{4, 0, 0}
	}
}

// imageIssuer 是 Gate 内部的 image 实现：按策略生成字符图片并保存答案。
// 它不是调用方接口；调用方只见 Gate.Issue / Gate.Check。
type imageIssuer struct{ store Store }

func newImageIssuer(store Store) *imageIssuer { return &imageIssuer{store: store} }

// issue 生成字符图片验证码，答案存入 Store。画布固定 120x40，
// 字号/噪点/干扰线由 issuePolicy 中的难度决定。
func (g *imageIssuer) issue(ctx context.Context, p issuePolicy, tenantID string) (*Challenge, error) {
	const (
		width  = 120
		height = 40
	)
	line := 0
	if p.image.line > 0 {
		line = base64Captcha.OptionShowSineLine
	}
	driver := base64Captcha.NewDriverString(
		height, width, p.image.noise, line, p.image.length,
		"23456789ABCDEFGHJKLMNPQRSTUVWXYZ", nil, nil, []string{"wqy-microhei.ttc"},
	)
	captcha := base64Captcha.NewCaptcha(driver, base64Captcha.DefaultMemStore)
	id, b64s, answer, err := captcha.Generate()
	if err != nil {
		return nil, err
	}
	if err := g.store.Save(ctx, id, Scope{TenantID: tenantID, Kind: KindImage}, answer, p.ttl); err != nil {
		return nil, err
	}
	return &Challenge{
		ID: id, Kind: KindImage, Data: b64s, ExpiresIn: int(p.ttl.Seconds()),
	}, nil
}

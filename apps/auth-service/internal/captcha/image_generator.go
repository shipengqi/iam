package captcha

import (
	"context"
	"encoding/json"
	"time"

	"github.com/mojocn/base64Captcha"
)

// ImageGenerator 用 mojocn/base64Captcha 生成字符图片验证码（Apache-2.0）。
type ImageGenerator struct {
	captcha *base64Captcha.Captcha
	store   Store
	ttl     time.Duration
}

func NewImageGenerator(store Store, ttl time.Duration) *ImageGenerator {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	driver := base64Captcha.NewDriverString(
		40, 120, 6,
		base64Captcha.OptionShowHollowLine|base64Captcha.OptionShowSineLine,
		4, "23456789ABCDEFGHJKLMNPQRSTUVWXYZ", nil, nil, nil,
	)
	return &ImageGenerator{
		captcha: base64Captcha.NewCaptcha(driver, base64Captcha.DefaultMemStore),
		store:   store,
		ttl:     ttl,
	}
}

// Generate 生成字符图片验证码，答案存入 Store。
func (g *ImageGenerator) Generate() (*Challenge, error) {
	id, b64s, answer, err := g.captcha.Generate()
	if err != nil {
		return nil, err
	}
	if err := g.store.Save(context.Background(), id, answer, g.ttl); err != nil {
		return nil, err
	}
	return &Challenge{
		ID: id, Mode: ModeImage, Data: b64s, ExpiresIn: int(g.ttl.Seconds()),
	}, nil
}

// Verify 校验字符答案。
func (g *ImageGenerator) Verify(id, text string) (bool, error) {
	return g.store.Verify(context.Background(), id, text)
}

// EncodeAnswer 把字符答案编码为存储字符串。
func EncodeAnswer(a Answer) string {
	if a.Text != "" {
		return a.Text
	}
	b, _ := json.Marshal(a)
	return string(b)
}

func DecodeCoordinateAnswer(s string) (Answer, error) {
	var a Answer
	err := json.Unmarshal([]byte(s), &a)
	return a, err
}

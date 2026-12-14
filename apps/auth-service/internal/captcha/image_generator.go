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

// discardStore 是交给 base64Captcha 的空 Store。
//
// base64Captcha.Captcha.Generate 在返回前无条件调用 Store.Set，而库的默认实现
// base64Captcha.DefaultMemStore 是一个上限 10240 条的进程级全局 map，所有写入
// 串在同一把 mutex 上。本包的答案由 Store（生产 Redis）保存、校验也只读 Store，
// 那张全局表从头到尾不会被读——留着它只会让每次签发都抢一次全局锁、并随签发量
// 占用内存。所以这里换成空实现：签发不触碰任何进程内共享状态。
type discardStore struct{}

var _ base64Captcha.Store = discardStore{}

// Set 丢弃答案：答案的唯一真相在 Store（含 TTL 与租户绑定）。
func (discardStore) Set(string, string) error { return nil }

// Get 永远返回空：本包不走 base64Captcha 的读取路径。
func (discardStore) Get(string, bool) string { return "" }

// Verify 永远为 false：答案比对只在 Gate.Check 里做（含绑定校验与单次消费）。
func (discardStore) Verify(string, string, bool) bool { return false }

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
	// 第二参数只用于满足 Generate 的 Set 调用，不能传 DefaultMemStore（见 discardStore）。
	c := base64Captcha.NewCaptcha(driver, discardStore{})
	id, b64s, answer, err := c.Generate()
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

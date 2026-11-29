// Package captcha 实现图形验证码：标准库生成 PNG，存储与校验由 Store 接口抽象。
package captcha

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math/big"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/redis/go-redis/v9"
)

const (
	DefaultTTL = 5 * time.Minute
	width      = 120
	height     = 40
	codeLength = 4
)

// 去除易混淆字符 0/O/1/l/I。
const alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

var ErrInvalid = errors.New("captcha: invalid or expired")
var ErrRequired = errors.New("captcha: required")

// Store 抽象验证码存储（生产用 Redis，测试用内存）。
type Store interface {
	Save(ctx context.Context, id, answer string, ttl time.Duration) error
	// Verify 校验并消费验证码（一次性）。成功返回 true。
	Verify(ctx context.Context, id, answer string) (bool, error)
	// VerifyWithValue 取出并消费答案原文（行为验证码需读取结构化坐标）。
	VerifyWithValue(ctx context.Context, id string) (string, error)
}

// Generator 生成验证码图片与答案。
type Generator struct{}

func NewGenerator() *Generator { return &Generator{} }

// Generate 返回验证码 ID、PNG 字节与答案（答案仅用于测试/存储，不返回给客户端）。
func (g *Generator) Generate() (id, answer string, pngBytes []byte, err error) {
	answer, err = randomCode(codeLength)
	if err != nil {
		return "", "", nil, err
	}
	idBytes := make([]byte, 12)
	if _, err = rand.Read(idBytes); err != nil {
		return "", "", nil, err
	}
	id = fmt.Sprintf("%x", idBytes)

	img := drawCode(answer)
	var buf bytes.Buffer
	if err = png.Encode(&buf, img); err != nil {
		return "", "", nil, err
	}
	return id, answer, buf.Bytes(), nil
}

func randomCode(n int) (string, error) {
	var sb strings.Builder
	for i := 0; i < n; i++ {
		idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			return "", err
		}
		sb.WriteByte(alphabet[idx.Int64()])
	}
	return sb.String(), nil
}

// drawCode 用标准库绘制带干扰线的验证码图片。
func drawCode(code string) image.Image {
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	bg := color.RGBA{R: 245, G: 245, B: 250, A: 255}
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			img.Set(x, y, bg)
		}
	}
	// 干扰线
	palette := []color.RGBA{
		{R: 200, G: 210, B: 230, A: 255},
		{R: 220, G: 200, B: 210, A: 255},
		{R: 190, G: 220, B: 200, A: 255},
	}
	for i := 0; i < 6; i++ {
		x0 := (i * 19) % width
		c := palette[i%len(palette)]
		for y := 0; y < height; y++ {
			x := (x0 + y/2) % width
			img.Set(x, y, c)
		}
	}
	// 简化的点阵字形（5x7），避免依赖字体文件。
	startX := 12
	for i, ch := range []byte(code) {
		drawGlyph(img, ch, startX+i*26, 8, color.RGBA{R: 40, G: 50, B: 90, A: 255})
	}
	return img
}

// 5x7 点阵字模（仅覆盖 alphabet 中的字符子集；未定义字符用 '?' 代替）。
var glyphs = map[byte][7]string{
	'2': {"01110", "10001", "00001", "00010", "00100", "01000", "11111"},
	'3': {"11110", "00001", "00001", "01110", "00001", "00001", "11110"},
	'4': {"00010", "00110", "01010", "10010", "11111", "00010", "00010"},
	'5': {"11111", "10000", "10000", "11110", "00001", "00001", "11110"},
	'6': {"00110", "01000", "10000", "11110", "10001", "10001", "01110"},
	'7': {"11111", "00001", "00010", "00100", "01000", "01000", "01000"},
	'8': {"01110", "10001", "10001", "01110", "10001", "10001", "01110"},
	'9': {"01110", "10001", "10001", "01111", "00001", "00001", "01110"},
	'A': {"01110", "10001", "10001", "11111", "10001", "10001", "10001"},
	'B': {"11110", "10001", "10001", "11110", "10001", "10001", "11110"},
	'C': {"01111", "10000", "10000", "10000", "10000", "10000", "01111"},
	'D': {"11110", "10001", "10001", "10001", "10001", "10001", "11110"},
	'E': {"11111", "10000", "10000", "11110", "10000", "10000", "11111"},
	'F': {"11111", "10000", "10000", "11110", "10000", "10000", "10000"},
	'G': {"01111", "10000", "10000", "10111", "10001", "10001", "01110"},
	'H': {"10001", "10001", "10001", "11111", "10001", "10001", "10001"},
	'J': {"00111", "00010", "00010", "00010", "00010", "10010", "01100"},
	'K': {"10001", "10010", "10100", "11000", "10100", "10010", "10001"},
	'L': {"10000", "10000", "10000", "10000", "10000", "10000", "11111"},
	'M': {"10001", "11011", "10101", "10101", "10001", "10001", "10001"},
	'N': {"10001", "11001", "10101", "10011", "10001", "10001", "10001"},
	'P': {"11110", "10001", "10001", "11110", "10000", "10000", "10000"},
	'Q': {"01110", "10001", "10001", "10001", "10101", "10010", "01101"},
	'R': {"11110", "10001", "10001", "11110", "10100", "10010", "10001"},
	'S': {"01111", "10000", "10000", "01110", "00001", "00001", "11110"},
	'T': {"11111", "00100", "00100", "00100", "00100", "00100", "00100"},
	'U': {"10001", "10001", "10001", "10001", "10001", "10001", "01110"},
	'V': {"10001", "10001", "10001", "10001", "10001", "01010", "00100"},
	'W': {"10001", "10001", "10001", "10101", "10101", "11011", "10001"},
	'X': {"10001", "10001", "01010", "00100", "01010", "10001", "10001"},
	'Y': {"10001", "10001", "01010", "00100", "00100", "00100", "00100"},
	'Z': {"11111", "00001", "00010", "00100", "01000", "10000", "11111"},
	'?': {"01110", "10001", "00001", "00010", "00100", "00000", "00100"},
}

func drawGlyph(img *image.RGBA, ch byte, x0, y0 int, c color.RGBA) {
	rows, ok := glyphs[ch]
	if !ok {
		rows = glyphs['?']
	}
	for row, line := range rows {
		for col, pixel := range line {
			if pixel == '1' {
				img.Set(x0+col*2, y0+row*3, c)
				img.Set(x0+col*2+1, y0+row*3, c)
			}
		}
	}
}

// captchaKey 是所有后端统一的验证码 key（不含租户，id 本身已全局唯一）。
func captchaKey(id string) string { return "iam:captcha:" + id }

// sharedStore 承载两个消费点的公共 onetime 映射逻辑：
// NotFound 是「没有验证码」的领域结果（false,nil / "",nil），
// Conflict/Unavailable 是必须上抛的 503，绝不再与「不存在」同码。
type sharedStore struct{ cred onetime.Credential }

// NewStore 是规范构造函数，可注入任意 Credential。
func NewStore(cred onetime.Credential) Store { return &sharedStore{cred: cred} }

// NewRedisStore 是生产便捷构造。
func NewRedisStore(rdb *redis.Client) Store {
	return NewStore(onetime.New(onetime.NewRedisBackend(rdb), onetime.DefaultMaxAttempts))
}

// NewMemoryStore 构造基于 MemoryBackend 的测试 store。
func NewMemoryStore() Store {
	return NewStore(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))
}

func (s *sharedStore) Save(ctx context.Context, id, answer string, ttl time.Duration) error {
	if s == nil || s.cred == nil {
		return errors.New("captcha: store not configured")
	}
	if id == "" || answer == "" {
		return errors.New("captcha: empty id/answer")
	}
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	return s.cred.Issue(ctx, captchaKey(id), answer, ttl)
}

func (s *sharedStore) Verify(ctx context.Context, id, answer string) (bool, error) {
	if s == nil || s.cred == nil {
		return false, unavailableError("store not configured", nil)
	}
	var stored string
	switch r := s.cred.Take(ctx, captchaKey(id), &stored); r.Outcome {
	case onetime.OutcomeConsumed:
		return strings.EqualFold(stored, answer), nil
	case onetime.OutcomeNotFound:
		return false, nil // 无验证码：由 handler 映射为 ErrRequired/ErrInvalid
	case onetime.OutcomeConflict, onetime.OutcomeUnavailable:
		return false, unavailableError(r.Outcome.String(), r.Err)
	default:
		return false, unavailableError("unknown outcome", nil)
	}
}

func (s *sharedStore) VerifyWithValue(ctx context.Context, id string) (string, error) {
	if s == nil || s.cred == nil {
		return "", unavailableError("store not configured", nil)
	}
	var stored string
	switch r := s.cred.Take(ctx, captchaKey(id), &stored); r.Outcome {
	case onetime.OutcomeConsumed:
		return stored, nil
	case onetime.OutcomeNotFound:
		return "", nil // 无验证码
	case onetime.OutcomeConflict, onetime.OutcomeUnavailable:
		return "", unavailableError(r.Outcome.String(), r.Err)
	default:
		return "", unavailableError("unknown outcome", nil)
	}
}

func unavailableError(reason string, err error) error {
	detail := reason
	if err != nil {
		detail = err.Error()
	}
	return response.NewAPIError(response.CodeStateUnavailable,
		"captcha store temporarily unavailable", map[string]any{"reason": detail})
}

// RedisStore / MemoryStore 是共享实现的具名视图，保持既有调用方类型名不变。
type RedisStore = sharedStore
type MemoryStore = sharedStore

var (
	_ Store = (*sharedStore)(nil)
	_ Store = (*RedisStore)(nil)
	_ Store = (*MemoryStore)(nil)
)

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
	"sync"
	"time"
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

// MemoryStore 是进程内验证码存储，仅供测试。
type MemoryStore struct {
	mu     sync.Mutex
	values map[string]memoryEntry
}
type memoryEntry struct {
	answer    string
	expiresAt time.Time
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{values: map[string]memoryEntry{}}
}

func (s *MemoryStore) Save(ctx context.Context, id, answer string, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values[id] = memoryEntry{answer: answer, expiresAt: time.Now().Add(ttl)}
	return nil
}

func (s *MemoryStore) Verify(ctx context.Context, id, answer string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.values[id]
	if !ok || time.Now().After(entry.expiresAt) {
		delete(s.values, id)
		return false, nil
	}
	delete(s.values, id) // 一次性消费
	return strings.EqualFold(entry.answer, answer), nil
}

func (s *MemoryStore) VerifyWithValue(ctx context.Context, id string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.values[id]
	if !ok || time.Now().After(entry.expiresAt) {
		delete(s.values, id)
		return "", nil
	}
	delete(s.values, id)
	return entry.answer, nil
}

var _ Store = (*MemoryStore)(nil)

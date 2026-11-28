package service

import (
	"crypto/rand"
	"encoding/hex"
	"time"
)

// newID 生成带前缀的紧凑唯一 ID（时间戳 + 随机字节）。
// 生产可换为 UUIDv7；此处避免引入外部依赖且保证趋势有序。
func newID(prefix string) string {
	ts := time.Now().UTC().UnixMilli()
	buf := make([]byte, 6)
	_, _ = rand.Read(buf)
	return prefix + "_" + strconvFormat(ts) + hex.EncodeToString(buf)
}

func strconvFormat(n int64) string {
	// 用固定宽度十六进制，保证字典序与时间序一致。
	const digits = "0123456789abcdef"
	var out [16]byte
	i := len(out)
	v := uint64(n)
	for i > 0 {
		i--
		out[i] = digits[v&0xF]
		v >>= 4
	}
	return string(out[:])
}

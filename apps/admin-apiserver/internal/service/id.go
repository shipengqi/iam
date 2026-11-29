package service

import (
	"crypto/rand"
	"encoding/base64"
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

// NewID 是跨包（SCIM 等）生成实体 ID 的唯一入口。
func NewID(prefix string) string { return newID(prefix) }

// NewSecretToken 生成一次性明文凭据（SCIM Token、随机初始密码）。
// 一次性凭据要求不可预测的高熵随机串，与有序实体 ID 语义不同，故独立命名。
func NewSecretToken(size int) string {
	buf := make([]byte, size)
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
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

// Package passwordhash 是密码与客户端密钥哈希的唯一真相源。
//
// 它把「预哈希 + bcrypt」封装在模块内部：调用方只传入任意长度的明文，不再
// 感知 bcrypt 的 72 字节输入上限，也不直接依赖 bcrypt 的 cost 与编码格式。
// 预哈希使用 SHA-256 的十六进制编码（64 字节 ASCII，无 NUL），因此任意长度
// 的密码（含多字节 UTF-8）都能稳定落入 bcrypt 的有效输入范围。
//
// 存储格式带版本前缀：
//
//	$iam-sha256$<bcrypt of hex(sha256(password))>   // 当前格式，无长度上限
//	$2a$12$...                                     // 历史格式，仍可校验，但 NeedsRehash 为 true
//
// 版本前缀是密码哈希的标准做法（与 Argon2id / scrypt 的编码一致），不是代码
// 兼容层：校验分支只有「当前」与「历史」两条，历史分支唯一职责是让用户下次
// 登录时自动升级到当前格式。
package passwordhash

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// DefaultCost 是规范要求的最低 bcrypt 强度。
const DefaultCost = 12

// Prefix 标识当前哈希格式（预哈希 + bcrypt）。
const Prefix = "$iam-sha256$"

// Hasher 提供密码哈希与校验。零值不可用，必须通过 New 构造。
type Hasher struct {
	cost int
}

// New 构造指定强度的 Hasher。cost 必须在 bcrypt 允许的范围内。
func New(cost int) (*Hasher, error) {
	if cost < bcrypt.MinCost || cost > bcrypt.MaxCost {
		return nil, fmt.Errorf("passwordhash: cost %d out of range [%d,%d]", cost, bcrypt.MinCost, bcrypt.MaxCost)
	}
	return &Hasher{cost: cost}, nil
}

// Default 返回使用 DefaultCost 的 Hasher。它无状态，可并发共享。
func Default() *Hasher {
	h, err := New(DefaultCost)
	if err != nil {
		panic("passwordhash: invalid default cost: " + err.Error())
	}
	return h
}

// Hash 生成当前格式的密码哈希。明文长度不受 bcrypt 72 字节上限约束。
func (h *Hasher) Hash(password string) (string, error) {
	if h == nil {
		return "", fmt.Errorf("passwordhash: nil hasher")
	}
	encoded, err := bcrypt.GenerateFromPassword(prehash(password), h.cost)
	if err != nil {
		return "", err
	}
	return Prefix + string(encoded), nil
}

// Verify 校验明文与哈希是否匹配。哈希非法或明文不匹配都返回 false。
func (h *Hasher) Verify(hash, password string) bool {
	if h == nil || hash == "" {
		return false
	}
	input := []byte(password)
	if strings.HasPrefix(hash, Prefix) {
		input = prehash(password)
		hash = strings.TrimPrefix(hash, Prefix)
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), input) == nil
}

// Cost 读取哈希中固化的 bcrypt 强度，兼容当前与历史格式。
func (h *Hasher) Cost(hash string) (int, error) {
	if h == nil {
		return 0, fmt.Errorf("passwordhash: nil hasher")
	}
	return bcrypt.Cost([]byte(strings.TrimPrefix(hash, Prefix)))
}

// IsCurrent 判断哈希是否已是当前格式且强度达标。
// NeedsRehash 之类的升级判断应只依赖本方法，不自行解析哈希字符串。
func (h *Hasher) IsCurrent(hash string) bool {
	if h == nil || !strings.HasPrefix(hash, Prefix) {
		return false
	}
	cost, err := h.Cost(hash)
	return err == nil && cost == h.cost
}

// prehash 把明文压缩为固定 64 字节的十六进制摘要。
// 这是本模块对调用方隐藏的实现细节，不得在模块外使用。
func prehash(password string) []byte {
	sum := sha256.Sum256([]byte(password))
	return []byte(hex.EncodeToString(sum[:]))
}

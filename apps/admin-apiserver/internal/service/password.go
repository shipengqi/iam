package service

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode"

	"github.com/iam-platform/iam/packages/go/platform/response"
	"golang.org/x/crypto/bcrypt"
)

// BcryptCost 密码哈希强度，规范要求 ≥ 12。
const BcryptCost = 12

// PasswordPolicy 租户密码策略（可从 tenants.password_policy JSON 解析）。
type PasswordPolicy struct {
	MinLength     int  `json:"min_length"`
	MaxLength     int  `json:"max_length"`
	RequireUpper  bool `json:"require_upper"`
	RequireLower  bool `json:"require_lower"`
	RequireDigit  bool `json:"require_digit"`
	RequireSymbol bool `json:"require_symbol"`
	CheckLeaked   bool `json:"check_leaked"`
}

func DefaultPasswordPolicy() PasswordPolicy {
	return PasswordPolicy{
		MinLength: 8, MaxLength: 128,
		RequireUpper: true, RequireLower: true, RequireDigit: true, RequireSymbol: true,
		CheckLeaked: true,
	}
}

// 常见弱密码哈希集合（SHA-256），离线可用，私有化部署不依赖外网。
// 生产应从数据文件加载更完整的泄露库；此处内置高频样本演示机制。
var weakPasswordHashes = map[string]struct{}{
	sha256Hex("123456"): {},
	sha256Hex("12345678"): {},
	sha256Hex("password"): {},
	sha256Hex("qwerty"): {},
	sha256Hex("111111"): {},
	sha256Hex("abc123"): {},
	sha256Hex("admin"): {},
	sha256Hex("123456789"): {},
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// ValidatePassword 按策略校验密码强度，返回 APIError 便于 Handler 统一响应。
func ValidatePassword(password string, p PasswordPolicy) *response.APIError {
	if p.MinLength == 0 {
		p = DefaultPasswordPolicy()
	}
	runes := []rune(password)
	if len(runes) < p.MinLength || len(runes) > p.MaxLength {
		return response.NewAPIError(response.CodeValidation,
			fmt.Sprintf("password length must be %d-%d", p.MinLength, p.MaxLength), nil)
	}
	var hasUpper, hasLower, hasDigit, hasSymbol bool
	for _, r := range runes {
		switch {
		case unicode.IsUpper(r): hasUpper = true
		case unicode.IsLower(r): hasLower = true
		case unicode.IsDigit(r): hasDigit = true
		case unicode.IsSymbol(r) || unicode.IsPunct(r): hasSymbol = true
		}
	}
	missing := []string{}
	if p.RequireUpper && !hasUpper { missing = append(missing, "uppercase") }
	if p.RequireLower && !hasLower { missing = append(missing, "lowercase") }
	if p.RequireDigit && !hasDigit { missing = append(missing, "digit") }
	if p.RequireSymbol && !hasSymbol { missing = append(missing, "symbol") }
	if len(missing) > 0 {
		return response.NewAPIError(response.CodeValidation, "password too weak", map[string]any{
			"missing": missing,
		})
	}
	if p.CheckLeaked {
		if _, leaked := weakPasswordHashes[strings.ToLower(sha256Hex(password))]; leaked {
			return response.NewAPIError(response.CodeValidation, "password is in leaked dictionary", nil)
		}
	}
	return nil
}

// HashPassword 生成 bcrypt 哈希。
func HashPassword(password string) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), BcryptCost)
	return string(bytes), err
}

// VerifyPassword 校验明文与哈希是否匹配。
func VerifyPassword(password, hash string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// NeedsRehash 判断哈希是否需要升级（成本低于当前要求）。
func NeedsRehash(hash string) bool {
	cost, err := bcrypt.Cost([]byte(hash))
	if err != nil {
		return true
	}
	return cost < BcryptCost
}

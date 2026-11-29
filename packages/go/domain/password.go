package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode"
)

// 本文件是密码策略的唯一真相源：PasswordPolicy 定义（见 tenant_config.go）、
// 弱口令字典、校验逻辑都收敛在此。admin 与 auth 两侧只做错误映射 adapter，
// 不再各自复制策略类型与字典（否则策略漂移无 locality）。

// PasswordValidationError 是结构化的密码校验失败，供各调用方映射为 HTTP 错误。
type PasswordValidationError struct {
	Reason  PasswordValidationReason
	Missing []string // Reason=MissingComplexity 时列出缺失项
	Message string
}

type PasswordValidationReason int

const (
	PasswordInvalidLength PasswordValidationReason = iota
	PasswordMissingComplexity
	PasswordLeaked
)

func (e *PasswordValidationError) Error() string { return e.Message }

// weakPasswordHashes 是唯一的弱口令字典（SHA-256）。
// 内置高频样本保证私有化部署离线可用；生产可在此加载更完整泄露库。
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

// ValidatePassword 按策略校验密码强度。policy 为零值时使用安全基线默认值，
// 保证调用方不会因漏配而放行弱口令。
func ValidatePassword(password string, policy PasswordPolicy) *PasswordValidationError {
	if policy == (PasswordPolicy{}) {
		policy = DefaultTenantConfig().Password
	}
	runes := []rune(password)
	if len(runes) < policy.MinLength || len(runes) > policy.MaxLength {
		return &PasswordValidationError{
			Reason:  PasswordInvalidLength,
			Message: fmt.Sprintf("password length must be %d-%d", policy.MinLength, policy.MaxLength),
		}
	}
	var upper, lower, digit, symbol bool
	for _, r := range runes {
		switch {
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsLower(r):
			lower = true
		case unicode.IsDigit(r):
			digit = true
		case unicode.IsSymbol(r) || unicode.IsPunct(r):
			symbol = true
		}
	}
	missing := []string{}
	if policy.RequireUpper && !upper {
		missing = append(missing, "uppercase")
	}
	if policy.RequireLower && !lower {
		missing = append(missing, "lowercase")
	}
	if policy.RequireDigit && !digit {
		missing = append(missing, "digit")
	}
	if policy.RequireSymbol && !symbol {
		missing = append(missing, "symbol")
	}
	if len(missing) > 0 {
		return &PasswordValidationError{
			Reason: PasswordMissingComplexity, Missing: missing, Message: "password too weak",
		}
	}
	if policy.CheckLeaked {
		if _, leaked := weakPasswordHashes[strings.ToLower(sha256Hex(password))]; leaked {
			return &PasswordValidationError{
				Reason: PasswordLeaked, Message: "password is in leaked dictionary",
			}
		}
	}
	return nil
}

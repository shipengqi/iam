package domain

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"unicode"
)

// 本文件是密码策略的唯一真相源：PasswordPolicy 定义（见 tenant_config.go）、
// 弱口令字典与校验逻辑都收敛在此。admin 与 auth 两侧只做错误映射 adapter，
// 不再各自复制策略类型与字典（否则策略漂移无 locality）。
//
// 泄露检测分两层：domain 持有离线字典和策略判定；外部 HIBP k-anonymity
// 查询由 platform/passwordleak 实现并注入 PasswordLeakChecker。网络故障
// 是可观察的校验失败（PasswordLeakUnavailable），不是静默放行。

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
	PasswordLeakUnavailable
)

func (e *PasswordValidationError) Error() string { return e.Message }

// PasswordLeakChecker 是泄露密码查询的最小 seam。Check 只接受明文，
// 由实现决定 SHA-1 / k-anonymity / 离线字典等细节；调用方不感知网络。
type PasswordLeakChecker interface {
	Check(ctx context.Context, password string) (bool, error)
}

// OfflineLeaked 用内置离线字典判定密码是否泄露。字典存 SHA-1（HIBP 同算法），
// 使离线命中与在线结果使用同一指纹，避免两套字典语义漂移。
func OfflineLeaked(password string) bool {
	fingerprint := sha1Hex(password)
	_, leaked := weakPasswordHashes[fingerprint]
	return leaked
}

// SHA1Hex 暴露给泄露检测 adapter：HIBP 只接收前 5 位，绝不外传完整哈希或明文。
func SHA1Hex(password string) string { return sha1Hex(password) }

// weakPasswordHashes 是内置高频样本（SHA-1），保证私有化部署离线可用。
// 更完整的离线库或 HIBP 查询由 platform/passwordleak 叠加，不写回 domain。
var weakPasswordHashes = map[string]struct{}{
	sha1Hex("123456"):       {},
	sha1Hex("12345678"):     {},
	sha1Hex("password"):     {},
	sha1Hex("qwerty"):       {},
	sha1Hex("111111"):       {},
	sha1Hex("abc123"):       {},
	sha1Hex("admin"):        {},
	sha1Hex("123456789"):    {},
	sha1Hex("letmein"):      {},
	sha1Hex("welcome"):      {},
	sha1Hex("iloveyou"):     {},
	sha1Hex("monkey"):       {},
	sha1Hex("password1"):    {},
	sha1Hex("1234567"):      {},
	sha1Hex("000000"):       {},
	sha1Hex("qwerty123"):    {},
	sha1Hex("changeme"):     {},
	sha1Hex("correcthorse"): {},
}

func sha1Hex(s string) string {
	h := sha1.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

// ValidatePassword 用内置离线字典校验，供无需外部依赖的进程内策略检查使用。
// 生产注册/改密入口必须使用 ValidatePasswordWithChecker 注入完整 checker。
func ValidatePassword(password string, policy PasswordPolicy) *PasswordValidationError {
	return ValidatePasswordWithChecker(context.Background(), password, policy, nil)
}

// ValidatePasswordWithChecker 按策略校验密码强度。policy 为零值时使用安全基线默认值，
// 保证调用方不会因漏配而放行弱口令。checker 为 nil 时只做离线检测（显式本地 seam）。
func ValidatePasswordWithChecker(ctx context.Context, password string, policy PasswordPolicy, checker PasswordLeakChecker) *PasswordValidationError {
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
		if checker == nil {
			if OfflineLeaked(password) {
				return &PasswordValidationError{
					Reason: PasswordLeaked, Message: "password is in leaked dictionary",
				}
			}
			return nil
		}
		leaked, err := checker.Check(ctx, password)
		if err != nil {
			return &PasswordValidationError{
				Reason: PasswordLeakUnavailable, Message: "password leak check is unavailable",
			}
		}
		if leaked {
			return &PasswordValidationError{
				Reason: PasswordLeaked, Message: "password is in leaked dictionary",
			}
		}
	}
	return nil
}

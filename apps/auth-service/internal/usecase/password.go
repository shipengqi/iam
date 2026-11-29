package usecase

import (
	"crypto/sha256"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

var weakHashes = map[string]struct{}{
	sha("123456"): {}, sha("12345678"): {}, sha("password"): {},
	sha("qwerty"): {}, sha("111111"): {}, sha("abc123"): {},
	sha("admin"): {}, sha("123456789"): {},
}

func sha(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// ValidatePassword 按租户密码策略校验口令，供注册与找回密码流程共用。
func ValidatePassword(password string, policy domain.PasswordPolicy) error {
	return validatePassword(password, policy)
}

func validatePassword(password string, policy domain.PasswordPolicy) error {
	runes := []rune(password)
	if len(runes) < policy.MinLength || len(runes) > policy.MaxLength {
		return response.NewAPIError(response.CodeValidation,
			fmt.Sprintf("password length must be %d-%d", policy.MinLength, policy.MaxLength), nil)
	}
	var upper, lower, digit, symbol bool
	for _, r := range runes {
		switch {
		case unicode.IsUpper(r): upper = true
		case unicode.IsLower(r): lower = true
		case unicode.IsDigit(r): digit = true
		case unicode.IsSymbol(r) || unicode.IsPunct(r): symbol = true
		}
	}
	missing := []string{}
	if policy.RequireUpper && !upper { missing = append(missing, "uppercase") }
	if policy.RequireLower && !lower { missing = append(missing, "lowercase") }
	if policy.RequireDigit && !digit { missing = append(missing, "digit") }
	if policy.RequireSymbol && !symbol { missing = append(missing, "symbol") }
	if len(missing) > 0 {
		return response.NewAPIError(response.CodeValidation, "password too weak", map[string]any{"missing": missing})
	}
	if policy.CheckLeaked {
		if _, ok := weakHashes[strings.ToLower(sha(password))]; ok {
			return response.NewAPIError(response.CodeValidation, "password is in leaked dictionary", nil)
		}
	}
	return nil
}

func newID(prefix string) string {
	ts := time.Now().UTC().UnixMilli()
	buf := make([]byte, 6)
	_, _ = rand.Read(buf)
	return fmt.Sprintf("%s_%x%x", prefix, ts, buf)
}

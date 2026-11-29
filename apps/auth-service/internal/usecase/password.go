package usecase

import (
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// ValidatePassword 按租户密码策略校验口令，供注册与找回密码流程共用。
// 策略规则与弱口令字典的唯一真相源在 domain；本函数把结构化错误映射为
// 认证面 APIError，是薄 adapter。
func ValidatePassword(password string, policy domain.PasswordPolicy) error {
	return validatePassword(password, policy)
}

func validatePassword(password string, policy domain.PasswordPolicy) error {
	err := domain.ValidatePassword(password, policy)
	if err == nil {
		return nil
	}
	var ve *domain.PasswordValidationError
	if errors.As(err, &ve) {
		var details any
		if ve.Reason == domain.PasswordMissingComplexity {
			details = map[string]any{"missing": ve.Missing}
		}
		return response.NewAPIError(response.CodeValidation, ve.Message, details)
	}
	return response.Internal(err)
}

func newID(prefix string) string {
	ts := time.Now().UTC().UnixMilli()
	buf := make([]byte, 6)
	_, _ = rand.Read(buf)
	return fmt.Sprintf("%s_%x%x", prefix, ts, buf)
}

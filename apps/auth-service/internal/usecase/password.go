package usecase

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// ValidatePassword 用离线字典校验，供无需外部依赖的进程内策略检查使用。
// 注册与找回入口必须使用 ValidatePasswordWithChecker。
func ValidatePassword(password string, policy domain.PasswordPolicy) error {
	return ValidatePasswordWithChecker(context.Background(), password, policy, nil)
}

// ValidatePasswordWithChecker 把 domain 的结构化校验错误映射为认证面 APIError。
// 泄露源不可用时返回 503（state unavailable），不把查询失败当作未泄露。
func ValidatePasswordWithChecker(ctx context.Context, password string, policy domain.PasswordPolicy, checker domain.PasswordLeakChecker) error {
	err := domain.ValidatePasswordWithChecker(ctx, password, policy, checker)
	if err == nil {
		return nil
	}
	var ve *domain.PasswordValidationError
	if errors.As(err, &ve) {
		if ve.Reason == domain.PasswordLeakUnavailable {
			return response.NewAPIError(response.CodeStateUnavailable, ve.Message, nil)
		}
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

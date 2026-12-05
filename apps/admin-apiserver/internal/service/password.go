package service

import (
	"context"
	"errors"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// BcryptCost 密码哈希强度，规范要求 ≥ 12。
const BcryptCost = passwordhash.DefaultCost

// PasswordPolicy 是 domain.PasswordPolicy 的别名：策略定义只有 domain 一份，
// 管理侧不再维护平行类型。保留别名以便现有装配与测试无需批量改名。
type PasswordPolicy = domain.PasswordPolicy

// DefaultPasswordPolicy 返回与租户默认配置一致的密码策略。
func DefaultPasswordPolicy() PasswordPolicy {
	return domain.DefaultTenantConfig().Password
}

// ValidatePassword 用离线字典校验，供管理面策略自检与单元测试使用。
// 用户/SCIM 写入必须走 ValidatePasswordWithChecker，由装配层注入完整泄露检测源。
func ValidatePassword(password string, p PasswordPolicy) *response.APIError {
	return ValidatePasswordWithChecker(context.Background(), password, p, nil)
}

// ValidatePasswordWithChecker 把 domain 的结构化校验错误映射为管理面 APIError。
// 泄露源不可用时返回 state unavailable（503），绝不把查询失败当作「未泄露」。
func ValidatePasswordWithChecker(ctx context.Context, password string, p PasswordPolicy, checker domain.PasswordLeakChecker) *response.APIError {
	err := domain.ValidatePasswordWithChecker(ctx, password, p, checker)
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

// HashPassword 生成当前格式的密码哈希。长度不受 bcrypt 72 字节上限约束。
func HashPassword(password string) (string, error) {
	return passwordhash.Default().Hash(password)
}

// VerifyPassword 校验明文与哈希是否匹配。
func VerifyPassword(password, hash string) bool {
	return passwordhash.Default().Verify(hash, password)
}

// NeedsRehash 判断哈希是否需要升级（非当前格式或成本低于当前要求）。
func NeedsRehash(hash string) bool {
	return !passwordhash.Default().IsCurrent(hash)
}

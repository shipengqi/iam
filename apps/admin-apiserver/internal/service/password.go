package service

import (
	"errors"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"golang.org/x/crypto/bcrypt"
)

// BcryptCost 密码哈希强度，规范要求 ≥ 12。
const BcryptCost = 12

// PasswordPolicy 是 domain.PasswordPolicy 的别名：策略定义只有 domain 一份，
// 管理侧不再维护平行类型。保留别名以便现有装配与测试无需批量改名。
type PasswordPolicy = domain.PasswordPolicy

// DefaultPasswordPolicy 返回与租户默认配置一致的密码策略。
func DefaultPasswordPolicy() PasswordPolicy {
	return domain.DefaultTenantConfig().Password
}

// ValidatePassword 把 domain 的结构化校验错误映射为管理面 APIError。
// 策略规则与弱口令字典都在 domain，本函数只是错误语义 adapter。
func ValidatePassword(password string, p PasswordPolicy) *response.APIError {
	err := domain.ValidatePassword(password, p)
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

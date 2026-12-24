package repository

import (
	"context"
	"errors"
	"strings"

	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

var (
	ErrNotFound      = errors.New("repository: not found")
	ErrDuplicateCode = errors.New("repository: duplicate code")
	ErrOrgDepthLimit = errors.New("repository: org depth limit exceeded")
	// ErrTenantMismatch 表示写入实体自带的 TenantID 与上下文租户不一致。
	// 实体上的 tenant 字段只用于写入值校验，绝不参与构造 WHERE。
	ErrTenantMismatch = errors.New("repository: entity tenant does not match context")
)

// tenantForDeclared 从 ctx 解析租户，并校验实体/rbac 端口声明的租户与之一致。
// 声明值只用于写入与一致性校验，查询限定始终由 db.QueryTenant 从 ctx 注入。
// duplicateError 把驱动的最终唯一约束防线映射为稳定业务错误。
// GORM TranslateError 已经能识别 gorm.ErrDuplicatedKey；字符串兜底覆盖少数驱动版本。
func duplicateError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, gorm.ErrDuplicatedKey) || errors.Is(err, ErrDuplicateCode) {
		return ErrDuplicateCode
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "duplicate key") || strings.Contains(msg, "duplicate entry") || strings.Contains(msg, "unique constraint failed") {
		return ErrDuplicateCode
	}
	return err
}

func tenantForDeclared(ctx context.Context, declaredTenant string) (string, error) {
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return "", err
	}
	if tenantID == "" || declaredTenant != tenantID {
		return "", ErrTenantMismatch
	}
	return tenantID, nil
}

package repository

import (
	"context"
	"errors"

	"github.com/iam-platform/iam/packages/go/platform/db"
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

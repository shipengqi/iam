// Package db 提供数据库访问封装，核心约束是所有租户级查询必须经 Query seam。
package db

import (
	"context"
	"fmt"

	"github.com/iam-platform/iam/packages/go/domain"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

// Store 封装 GORM；Query / Transaction / Within 统一管理隔离与事务，Raw 与 Scoped 已删除。
type Store struct {
	db *gorm.DB
}

func New(db *gorm.DB) *Store {
	return &Store{db: db}
}

// ResolveTenant 从上下文解析租户 ID，供构造子与测试独立验证。
// 返回空字符串表示受信任的系统调用。
func ResolveTenant(ctx context.Context) (string, error) {
	if domain.IsSystemCall(ctx) {
		return "", nil
	}
	tenantID, ok := domain.TenantIDFromContext(ctx)
	if !ok {
		return "", ErrTenantContextMissing
	}
	return tenantID, nil
}

// Transaction 在租户范围内开启事务；系统豁免走 System("transaction")，同样收口在 Query。
func (s *Store) Transaction(ctx context.Context, fn func(tx *gorm.DB) error) error {
	spec, err := Tenant(ctx)
	if domain.IsSystemCall(ctx) {
		spec, err = System("transaction")
	}
	if err != nil {
		return err
	}
	tx, err := s.Query(ctx, spec)
	if err != nil {
		return err
	}
	return tx.Transaction(fn)
}

// Open 按驱动创建数据库连接。
func Open(driver, dsn string) (*gorm.DB, error) {
	var dialector gorm.Dialector
	switch driver {
	case "postgres", "postgresql":
		dialector = postgres.Open(dsn)
	case "mysql":
		dialector = mysql.Open(dsn)
	default:
		return nil, fmt.Errorf("db: unsupported driver %q", driver)
	}
	return gorm.Open(dialector, &gorm.Config{TranslateError: true})
}

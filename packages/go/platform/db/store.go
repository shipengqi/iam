// Package db 提供数据库访问封装，核心约束是所有租户级查询必须携带 tenant_id。
package db

import (
	"context"
	"errors"
	"fmt"

	"github.com/iam-platform/iam/packages/go/domain"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

// ErrTenantContextMissing 表示租户级访问未注入租户上下文。
// 这是防止跨租户数据泄露的最后一道运行时防线。
var ErrTenantContextMissing = errors.New("db: tenant context missing")

// Store 封装 GORM，所有业务仓储必须通过 Scoped 获取 DB 句柄。
type Store struct {
	db *gorm.DB
}

func New(db *gorm.DB) *Store {
	return &Store{db: db}
}

// Scoped 返回一个「可安全复用」的租户句柄：自动附加 tenant_id 条件，
// 且调用方在其上任意次链式调用（Model / Where / Select …）都不会相互污染。
//
// 这是本 module 对外的一条保证，而非调用方的知识：
//   - ResolveTenant 在内部完成；
//   - tenant_id 条件在内部注入；
//   - Statement 隔离由末尾的 Session 建立——它把句柄恢复成 clone=2 的模板，
//     此后每次 getInstance() 都会复制 Statement，租户条件不会被调用方追加的
//     WHERE 累积污染，也无需「用完即弃、每次重新 Scoped」。
//
// 仅 WithSystemCall 的受信任内部调用不带租户条件（例如创建租户本身）。
func (s *Store) Scoped(ctx context.Context) (*gorm.DB, error) {
	tenantID, err := ResolveTenant(ctx)
	if err != nil {
		return nil, err
	}
	tx := s.db.WithContext(ctx)
	if tenantID != "" {
		tx = tx.Where("tenant_id = ?", tenantID)
	}
	return tx.Session(&gorm.Session{}), nil
}

// ResolveTenant 从上下文解析租户 ID，供守卫与测试独立验证。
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

// Raw 返回不带租户条件的句柄，仅限仓储内部实现使用。
// 业务代码禁止直接调用，代码审查需重点检查。
func (s *Store) Raw(ctx context.Context) *gorm.DB {
	return s.db.WithContext(ctx)
}

// Transaction 在租户范围内开启事务。
func (s *Store) Transaction(ctx context.Context, fn func(tx *gorm.DB) error) error {
	scoped, err := s.Scoped(ctx)
	if err != nil {
		return err
	}
	return scoped.Transaction(fn)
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

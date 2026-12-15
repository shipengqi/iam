// Package db 提供数据库访问封装，核心约束是所有租户级查询必须经 Query seam。
package db

import (
	"context"
	"fmt"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/configenv"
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

const (
	// 连接池默认值：覆盖 database/sql 的无限打开连接与仅保留 2 个空闲连接。
	defaultMaxOpenConns    = 25
	defaultMaxIdleConns    = 10
	defaultConnMaxLifetime = 30 * time.Minute
	defaultConnMaxIdleTime = 5 * time.Minute

	// 连接池参数的环境变量键；非法值在启动期失败并带上键名。
	EnvMaxOpenConns           = "DB_MAX_OPEN_CONNS"
	EnvMaxIdleConns           = "DB_MAX_IDLE_CONNS"
	EnvConnMaxLifetimeSeconds = "DB_CONN_MAX_LIFETIME_SECONDS"
	EnvConnMaxIdleTimeSeconds = "DB_CONN_MAX_IDLE_TIME_SECONDS"
)

// PoolConfig 是 *sql.DB 连接池参数。
type PoolConfig struct {
	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxLifetime time.Duration
	ConnMaxIdleTime time.Duration
}

// DefaultPoolConfig 返回进程默认的连接池参数。
func DefaultPoolConfig() PoolConfig {
	return PoolConfig{
		MaxOpenConns:    defaultMaxOpenConns,
		MaxIdleConns:    defaultMaxIdleConns,
		ConnMaxLifetime: defaultConnMaxLifetime,
		ConnMaxIdleTime: defaultConnMaxIdleTime,
	}
}

// PoolConfigFromEnv 从环境变量读取连接池参数；缺失键取默认值，非法值返回带键名的错误。
func PoolConfigFromEnv() (PoolConfig, error) {
	cfg := DefaultPoolConfig()
	var err error
	if cfg.MaxOpenConns, err = configenv.PositiveInt(EnvMaxOpenConns, cfg.MaxOpenConns); err != nil {
		return PoolConfig{}, fmt.Errorf("db: %w", err)
	}
	if cfg.MaxIdleConns, err = configenv.PositiveInt(EnvMaxIdleConns, cfg.MaxIdleConns); err != nil {
		return PoolConfig{}, fmt.Errorf("db: %w", err)
	}
	if cfg.ConnMaxLifetime, err = configenv.Duration(EnvConnMaxLifetimeSeconds, cfg.ConnMaxLifetime, time.Second); err != nil {
		return PoolConfig{}, fmt.Errorf("db: %w", err)
	}
	if cfg.ConnMaxIdleTime, err = configenv.Duration(EnvConnMaxIdleTimeSeconds, cfg.ConnMaxIdleTime, time.Second); err != nil {
		return PoolConfig{}, fmt.Errorf("db: %w", err)
	}
	if cfg.MaxIdleConns > cfg.MaxOpenConns {
		return PoolConfig{}, fmt.Errorf("db: %s (%d) must not exceed %s (%d)",
			EnvMaxIdleConns, cfg.MaxIdleConns, EnvMaxOpenConns, cfg.MaxOpenConns)
	}
	return cfg, nil
}

// poolConfigurer 是 *sql.DB 连接池参数的设置面，便于单测验证四项参数都被设置。
type poolConfigurer interface {
	SetMaxOpenConns(int)
	SetMaxIdleConns(int)
	SetConnMaxLifetime(time.Duration)
	SetConnMaxIdleTime(time.Duration)
}

func applyPoolConfig(pool poolConfigurer, cfg PoolConfig) {
	pool.SetMaxOpenConns(cfg.MaxOpenConns)
	pool.SetMaxIdleConns(cfg.MaxIdleConns)
	pool.SetConnMaxLifetime(cfg.ConnMaxLifetime)
	pool.SetConnMaxIdleTime(cfg.ConnMaxIdleTime)
}

func dialectorFor(driver, dsn string) (gorm.Dialector, error) {
	switch driver {
	case "postgres", "postgresql":
		return postgres.Open(dsn), nil
	case "mysql":
		return mysql.Open(dsn), nil
	default:
		return nil, fmt.Errorf("db: unsupported driver %q", driver)
	}
}

func openWithDialector(dialector gorm.Dialector, cfg PoolConfig) (*gorm.DB, error) {
	gdb, err := gorm.Open(dialector, &gorm.Config{TranslateError: true})
	if err != nil {
		return nil, err
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		return nil, fmt.Errorf("db: resolve sql.DB: %w", err)
	}
	applyPoolConfig(sqlDB, cfg)
	return gdb, nil
}

// Open 按驱动创建数据库连接，并应用可经环境变量覆盖的连接池参数。
func Open(driver, dsn string) (*gorm.DB, error) {
	cfg, err := PoolConfigFromEnv()
	if err != nil {
		return nil, err
	}
	dialector, err := dialectorFor(driver, dsn)
	if err != nil {
		return nil, err
	}
	return openWithDialector(dialector, cfg)
}

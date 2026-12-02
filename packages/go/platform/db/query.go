// Package db 的查询 seam：调用方只声明查询意图（租户表限定 / 系统豁免原因），
// module 负责注入 tenant_id 条件、句柄隔离与 WithSystemCall 豁免收口。
// Raw / Scoped 已从公开接口删除，Query 是唯一入口。
package db

import (
	"context"
	"errors"
	"regexp"

	"github.com/iam-platform/iam/packages/go/domain"
	"gorm.io/gorm"
)

var (
	// ErrTenantContextMissing 表示租户级访问未注入租户上下文（fail-closed 最后防线）。
	ErrTenantContextMissing = errors.New("db: tenant context missing")
	// ErrTenantMismatch 表示声明租户与可信 context 中的租户不一致。
	// 声明值不能覆盖 context：这是跨租户调用的硬拒绝。
	ErrTenantMismatch = errors.New("db: tenant mismatch")
	// ErrEmptySystemReason 表示系统豁免未说明原因。
	ErrEmptySystemReason = errors.New("db: system query requires reason")
	// ErrInvalidTable 表示表限定符不是合法 SQL 标识符。
	ErrInvalidTable = errors.New("db: invalid table qualifier")
)

// tableNameRE 拒绝 "users; DROP ..." 这类注入；只接受裸标识符。
var tableNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// QuerySpec 是唯一查询意图。字段私有，只能由构造子产生——防止手写 tenant_id 污染。
type QuerySpec struct {
	tenantID string // 空表示系统调用（无租户条件）
	table    string // 空 = "tenant_id"；非空 = "<table>.tenant_id"
	reason   string // 系统豁免原因，必须非空
	system   bool
}

// TenantID / Table / Reason / IsSystem 是只读访问器，供审计与测试断言；
// 不提供 setter，spec 一经构造不可变。
func (s QuerySpec) TenantID() string { return s.tenantID }
func (s QuerySpec) Table() string    { return s.table }
func (s QuerySpec) Reason() string   { return s.reason }
func (s QuerySpec) IsSystem() bool   { return s.system }

// Tenant 单表租户查询：ResolveTenant 失败即 fail-closed。
func Tenant(ctx context.Context) (QuerySpec, error) {
	tenantID, err := ResolveTenant(ctx)
	if err != nil {
		return QuerySpec{}, err
	}
	return QuerySpec{tenantID: tenantID}, nil
}

// TenantOf JOIN 显式表限定：生成 "<table>.tenant_id = ?"，table 必须是合法标识符。
func TenantOf(ctx context.Context, table string) (QuerySpec, error) {
	if !tableNameRE.MatchString(table) {
		return QuerySpec{}, ErrInvalidTable
	}
	tenantID, err := ResolveTenant(ctx)
	if err != nil {
		return QuerySpec{}, err
	}
	return QuerySpec{tenantID: tenantID, table: table}, nil
}

// System 平台级豁免（tenants 表等）：reason 必填，供审计与测试断言。
func System(reason string) (QuerySpec, error) {
	if reason == "" {
		return QuerySpec{}, ErrEmptySystemReason
	}
	return QuerySpec{reason: reason, system: true}, nil
}

// QueryPort 是唯一外部 seam。两个 adapter：*db.Store（生产）+ RecordingQuery（测试）。
type QueryPort interface {
	Query(ctx context.Context, spec QuerySpec) (*gorm.DB, error)
}

// Query 注入条件并返回 clone=2 的隔离句柄。
// 系统豁免由这里统一施加 WithSystemCall，调用方不再持有这个知识。
func (s *Store) Query(ctx context.Context, spec QuerySpec) (*gorm.DB, error) {
	base := s.db
	if active, ok := ctx.Value(transactionKey{}).(*transactionContext); ok {
		if active.store != s || (!spec.system && spec.tenantID != active.tenantID) {
			return nil, ErrTenantMismatch
		}
		base = active.tx
	}
	var tx *gorm.DB
	if spec.system {
		if spec.reason == "" {
			return nil, ErrEmptySystemReason
		}
		tx = base.Session(&gorm.Session{NewDB: true, Context: domain.WithSystemCall(ctx)})
	} else {
		if spec.tenantID == "" {
			return nil, ErrTenantContextMissing
		}
		column := "tenant_id"
		if spec.table != "" {
			if !tableNameRE.MatchString(spec.table) {
				return nil, ErrInvalidTable
			}
			column = spec.table + ".tenant_id"
		}
		tx = base.Session(&gorm.Session{NewDB: true, Context: ctx}).Where(column+" = ?", spec.tenantID)
	}
	// Session 把句柄恢复成 clone=2 模板：后续链式调用各自复制 Statement，
	// 租户条件不会被调用方追加的 WHERE 累积污染。
	return tx.Session(&gorm.Session{}), nil
}

var _ QueryPort = (*Store)(nil)

// QueryTenant 组合 Tenant(ctx) 与 QueryPort.Query，供只需单表租户句柄的仓储使用。
// 它不引入新的句柄来源：返回的句柄仍然只由 Query 产生，租户上下文缺失依旧 fail-closed。
func QueryTenant(ctx context.Context, port QueryPort) (*gorm.DB, error) {
	spec, err := Tenant(ctx)
	if err != nil {
		return nil, err
	}
	return port.Query(ctx, spec)
}

// BindTenant 在唯一可信编排边界把 tenantID 绑定到 context。
// tenantID 必须来自已验证的身份域或受信任的内部任务，不能来自未经校验的请求参数。
//
// 三种输入严格区分：
//   - context 无租户：新建带租户的 context；
//   - context 已有相同租户：原样复用，不改变身份域；
//   - context 已有不同租户：拒绝，声明值不得覆盖可信 context。
//
// 系统豁免 context 不能承载租户级操作；否则 WithSystemCall 会让 QueryTenant
// 丢失租户过滤。GormSource/QueryTenant 的隔离检查保持原样，本函数只是让
// 调用方在边界上先把可信租户放进 context。
func BindTenant(ctx context.Context, tenantID string) (context.Context, error) {
	if tenantID == "" {
		return nil, ErrTenantContextMissing
	}
	if domain.IsSystemCall(ctx) {
		return nil, ErrTenantContextMissing
	}
	if fromCtx, ok := domain.TenantIDFromContext(ctx); ok {
		if fromCtx != tenantID {
			return nil, ErrTenantMismatch
		}
		return ctx, nil
	}
	return domain.WithTenant(ctx, tenantID), nil
}

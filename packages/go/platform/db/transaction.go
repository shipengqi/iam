package db

import (
	"context"
	"database/sql"

	"github.com/iam-platform/iam/packages/go/domain"
	"gorm.io/gorm"
)

type transactionKey struct{}
type transactionContext struct {
	store    *Store
	tx       *gorm.DB
	tenantID string
}

// InTransaction reports whether ctx is currently executing inside a Store.Within
// transaction. Callers that memoize read-only policy views per HTTP request
// must bypass the memo when InTransaction(ctx) is true so in-transaction
// rechecks always observe authoritative transactional state.
func InTransaction(ctx context.Context) bool {
	_, ok := ctx.Value(transactionKey{}).(*transactionContext)
	return ok
}

// Within keeps all Query calls on this Store in one transaction. Tenant guards
// still apply. The callback context must not escape the callback. Nested calls
// use a savepoint; errors cannot leave a partially committed inner operation.
func (s *Store) Within(ctx context.Context, opts *sql.TxOptions, fn func(context.Context) error) error {
	tid, err := ResolveTenant(ctx)
	if err != nil {
		return err
	}
	base := s.db.Session(&gorm.Session{NewDB: true, Context: ctx})
	tenantID := tid
	if active, ok := ctx.Value(transactionKey{}).(*transactionContext); ok {
		if active.store != s {
			return ErrTenantMismatch
		}
		// 系统豁免没有租户 ID；嵌套在租户事务里时沿用外层事务的租户归属，
		// 以便系统 Query 命中同一句柄，又不会把声明租户提升为租户级权限。
		if domain.IsSystemCall(ctx) {
			tenantID = active.tenantID
		} else if active.tenantID != tid {
			return ErrTenantMismatch
		}
		base = active.tx.Session(&gorm.Session{NewDB: true, Context: ctx})
	}
	return base.Transaction(func(tx *gorm.DB) error {
		return fn(context.WithValue(ctx, transactionKey{}, &transactionContext{s, tx, tenantID}))
	}, opts)
}

package db

import (
	"context"
	"database/sql"

	"gorm.io/gorm"
)

type transactionKey struct{}
type transactionContext struct {
	store    *Store
	tx       *gorm.DB
	tenantID string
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
	if active, ok := ctx.Value(transactionKey{}).(*transactionContext); ok {
		if active.store != s || active.tenantID != tid {
			return ErrTenantMismatch
		}
		base = active.tx.Session(&gorm.Session{NewDB: true, Context: ctx})
	}
	return base.Transaction(func(tx *gorm.DB) error {
		return fn(context.WithValue(ctx, transactionKey{}, &transactionContext{s, tx, tid}))
	}, opts)
}

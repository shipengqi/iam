package db_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

var errFakePool = errors.New("fake pool does not execute SQL")

// basePool 只负责 BeginTx；txPool 才实现 Commit/Rollback，这样 GORM 会把
// Store.Within 识别为真正的事务开始，而不是把根连接当成已开启事务。
type basePool struct{}

var (
	_ gorm.ConnPool         = (*basePool)(nil)
	_ gorm.ConnPoolBeginner = (*basePool)(nil)
)

func (p *basePool) PrepareContext(context.Context, string) (*sql.Stmt, error) {
	return nil, errFakePool
}
func (p *basePool) ExecContext(context.Context, string, ...interface{}) (sql.Result, error) {
	return nil, errFakePool
}
func (p *basePool) QueryContext(context.Context, string, ...interface{}) (*sql.Rows, error) {
	return nil, errFakePool
}
func (p *basePool) QueryRowContext(context.Context, string, ...interface{}) *sql.Row { return nil }
func (p *basePool) BeginTx(context.Context, *sql.TxOptions) (gorm.ConnPool, error) {
	return &txPool{}, nil
}

type txPool struct{}

var (
	_ gorm.ConnPool    = (*txPool)(nil)
	_ gorm.TxCommitter = (*txPool)(nil)
)

func (p *txPool) PrepareContext(context.Context, string) (*sql.Stmt, error) {
	return nil, errFakePool
}
func (p *txPool) ExecContext(context.Context, string, ...interface{}) (sql.Result, error) {
	return nil, errFakePool
}
func (p *txPool) QueryContext(context.Context, string, ...interface{}) (*sql.Rows, error) {
	return nil, errFakePool
}
func (p *txPool) QueryRowContext(context.Context, string, ...interface{}) *sql.Row { return nil }
func (p *txPool) Commit() error                                                    { return nil }
func (p *txPool) Rollback() error                                                  { return nil }

type poolDialector struct {
	fakeDialector
	pool gorm.ConnPool
}

func (d poolDialector) Initialize(db *gorm.DB) error      { db.ConnPool = d.pool; return nil }
func (d poolDialector) SavePoint(*gorm.DB, string) error  { return nil }
func (d poolDialector) RollbackTo(*gorm.DB, string) error { return nil }

func newPoolStore(t *testing.T) (*db.Store, *basePool) {
	t.Helper()
	pool := &basePool{}
	gormDB, err := gorm.Open(poolDialector{pool: pool}, &gorm.Config{DryRun: true})
	if err != nil {
		t.Fatalf("open pool db: %v", err)
	}
	return db.New(gormDB), pool
}

func TestWithinSystemRejectsEmptyReason(t *testing.T) {
	store, _ := newPoolStore(t)
	called := false
	err := store.WithinSystem(context.Background(), "", func(context.Context, *gorm.DB) error {
		called = true
		return nil
	})
	if !errors.Is(err, db.ErrEmptySystemReason) {
		t.Fatalf("empty reason error = %v, want ErrEmptySystemReason", err)
	}
	if called {
		t.Fatal("callback ran despite an invalid system reason")
	}
}

func TestWithinSystemPropagatesSystemErrorThroughTransaction(t *testing.T) {
	store, _ := newPoolStore(t)
	ctx := domain.WithTenant(context.Background(), "t_1")
	err := store.Within(ctx, nil, func(txctx context.Context) error {
		return store.WithinSystem(txctx, "", func(context.Context, *gorm.DB) error {
			t.Error("callback ran despite an invalid system reason")
			return nil
		})
	})
	if !errors.Is(err, db.ErrEmptySystemReason) {
		t.Fatalf("nested system error = %v, want ErrEmptySystemReason", err)
	}
}

func TestWithinSystemQueryUsesTransactionHandle(t *testing.T) {
	store, pool := newPoolStore(t)
	var got *gorm.DB
	err := store.WithinSystem(context.Background(), "tx-handle-test", func(ctx context.Context, q *gorm.DB) error {
		got = q
		if !domain.IsSystemCall(ctx) {
			t.Error("callback context lost the system-call marker")
		}
		spec, err := db.System("second system query")
		if err != nil {
			return err
		}
		again, err := store.Query(ctx, spec)
		if err != nil {
			return err
		}
		if q.Statement.ConnPool != again.Statement.ConnPool {
			t.Error("a second Query in the same callback did not use the transaction handle")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Statement.ConnPool == pool {
		t.Fatal("WithinSystem query did not run on the transaction handle")
	}
}

func TestWithinStillRejectsForeignTenant(t *testing.T) {
	store, _ := newPoolStore(t)
	ctx := domain.WithTenant(context.Background(), "t_1")
	err := store.Within(ctx, nil, func(txctx context.Context) error {
		foreign := domain.WithTenant(txctx, "t_2")
		return store.Within(foreign, nil, func(context.Context) error { return nil })
	})
	if !errors.Is(err, db.ErrTenantMismatch) {
		t.Fatalf("foreign tenant nested transaction error = %v, want ErrTenantMismatch", err)
	}
}

func TestWithinSystemJoinsTenantTransaction(t *testing.T) {
	store, _ := newPoolStore(t)
	ctx := domain.WithTenant(context.Background(), "t_1")
	var outerPool, innerPool gorm.ConnPool
	err := store.Within(ctx, nil, func(txctx context.Context) error {
		spec, err := db.System("outer system query")
		if err != nil {
			return err
		}
		outer, err := store.Query(txctx, spec)
		if err != nil {
			return err
		}
		outerPool = outer.Statement.ConnPool
		return store.WithinSystem(txctx, "nested system query", func(_ context.Context, q *gorm.DB) error {
			innerPool = q.Statement.ConnPool
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	if outerPool == nil || innerPool != outerPool {
		t.Fatalf("nested system query left the tenant transaction: outer=%v inner=%v", outerPool, innerPool)
	}
}

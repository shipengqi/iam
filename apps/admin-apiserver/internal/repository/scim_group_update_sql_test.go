package repository

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type groupSQLResult int64

func (r groupSQLResult) LastInsertId() (int64, error) { return 0, nil }
func (r groupSQLResult) RowsAffected() (int64, error) { return int64(r), nil }

type groupSQLPool struct {
	affected int64
	queries  []string
}

func (p *groupSQLPool) PrepareContext(context.Context, string) (*sql.Stmt, error) { return nil, nil }
func (p *groupSQLPool) ExecContext(_ context.Context, q string, _ ...any) (sql.Result, error) {
	p.queries = append(p.queries, q)
	return groupSQLResult(p.affected), nil
}
func (p *groupSQLPool) QueryContext(_ context.Context, q string, _ ...any) (*sql.Rows, error) {
	p.queries = append(p.queries, q)
	return nil, errors.New("not implemented")
}
func (p *groupSQLPool) QueryRowContext(_ context.Context, q string, _ ...any) *sql.Row {
	p.queries = append(p.queries, q)
	return nil
}

func newGroupSQLStore(t *testing.T, affected int64) (*db.Store, *groupSQLPool) {
	t.Helper()
	pool := &groupSQLPool{affected: affected}
	gdb, err := gorm.Open(postgres.New(postgres.Config{Conn: pool}), &gorm.Config{
		SkipDefaultTransaction: true,
		Logger:                 logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatal(err)
	}
	return db.New(gdb), pool
}

func TestGormSCIMGroupUpdateUsesAtomicVersionCAS(t *testing.T) {
	store, pool := newGroupSQLStore(t, 1)
	repo := NewGormSCIMGroupRepository(store)
	ctx := domain.WithTenant(context.Background(), "t_lock")
	_ = repo.update(ctx, &domain.SCIMGroup{ID: "g1", TenantID: "t_lock", DisplayName: "n", Version: 3})
	var updates []string
	for _, q := range pool.queries {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(q)), "UPDATE ") {
			updates = append(updates, q)
		}
	}
	if len(updates) != 1 {
		t.Fatalf("expected 1 UPDATE, got %v", updates)
	}
	q := updates[0]
	if !strings.Contains(q, "version + 1") || !strings.Contains(q, "version = $") {
		t.Fatalf("UPDATE must atomically CAS and increment version: %q", q)
	}
}

func TestGormSCIMGroupUpdateReportsVersionConflict(t *testing.T) {
	store, _ := newGroupSQLStore(t, 0)
	repo := NewGormSCIMGroupRepository(store)
	ctx := domain.WithTenant(context.Background(), "t_lock")
	err := repo.update(ctx, &domain.SCIMGroup{ID: "g1", TenantID: "t_lock", DisplayName: "n", Version: 3})
	if !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("expected ErrVersionConflict, got %v", err)
	}
}

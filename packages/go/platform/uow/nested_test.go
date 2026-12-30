package uow_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type recordedOutbox struct {
	topic string
	event mq.Event
}

type fakeUowDB struct {
	mu            sync.Mutex
	policyVersion int64
	versionBumps  int
	tenantLocks   int
	outbox        []recordedOutbox
	savepoints    int
	rollbacks     int
}

var fakeDriverSeq atomic.Int64

func newFakeUowStore(t *testing.T, initialVersion int64) (*db.Store, *fakeUowDB) {
	t.Helper()
	state := &fakeUowDB{policyVersion: initialVersion}
	name := fmt.Sprintf("uow_fake_%d", fakeDriverSeq.Add(1))
	sql.Register(name, &fakeDriver{state: state})
	sqlDB, err := sql.Open(name, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	gdb, err := gorm.Open(postgres.New(postgres.Config{Conn: sqlDB}), &gorm.Config{
		Logger: logger.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	return db.New(gdb), state
}

type fakeDriver struct{ state *fakeUowDB }

func (d *fakeDriver) Open(string) (driver.Conn, error) { return &fakeConn{state: d.state}, nil }

type fakeConn struct{ state *fakeUowDB }

func (c *fakeConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not implemented") }
func (c *fakeConn) Close() error                        { return nil }
func (c *fakeConn) Begin() (driver.Tx, error)           { return fakeTx{}, nil }
func (c *fakeConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return fakeTx{}, nil
}

type fakeTx struct{}

func (fakeTx) Commit() error   { return nil }
func (fakeTx) Rollback() error { return nil }

func (c *fakeConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	q := strings.ToLower(query)
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	switch {
	case strings.HasPrefix(q, "savepoint "):
		c.state.savepoints++
	case strings.HasPrefix(q, "rollback to savepoint "):
		c.state.rollbacks++
	case strings.Contains(q, `update "tenants"`) && strings.Contains(q, "policy_version + 1"):
		c.state.policyVersion++
		c.state.versionBumps++
	case strings.Contains(q, `insert into "outbox_events"`):
		var topic string
		var raw string
		for _, a := range args {
			s, ok := a.Value.(string)
			if !ok {
				continue
			}
			if s == "audit" || s == "policy" {
				topic = s
			} else if strings.HasPrefix(s, "{") && strings.Contains(s, `"type"`) {
				raw = s
			}
		}
		var ev mq.Event
		if raw != "" {
			_ = json.Unmarshal([]byte(raw), &ev)
		}
		c.state.outbox = append(c.state.outbox, recordedOutbox{topic: topic, event: ev})
	}
	return driver.RowsAffected(1), nil
}

func (c *fakeConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	q := strings.ToLower(query)
	c.state.mu.Lock()
	if strings.Contains(q, `from "tenants"`) && strings.Contains(q, "for update") {
		c.state.tenantLocks++
	}
	ver := c.state.policyVersion
	c.state.mu.Unlock()
	if strings.Contains(q, `from "tenants"`) {
		if strings.Contains(q, `select "policy_version"`) {
			return &singleRow{cols: []string{"policy_version"}, vals: []driver.Value{ver}}, nil
		}
		return &singleRow{cols: []string{"id", "policy_version"}, vals: []driver.Value{"t_1", ver}}, nil
	}
	return &emptyRows{}, nil
}

type singleRow struct {
	cols []string
	vals []driver.Value
	done bool
}

func (r *singleRow) Columns() []string { return r.cols }
func (r *singleRow) Close() error      { return nil }
func (r *singleRow) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	copy(dest, r.vals)
	return nil
}

type emptyRows struct{}

func (*emptyRows) Columns() []string         { return []string{"id"} }
func (*emptyRows) Close() error              { return nil }
func (*emptyRows) Next([]driver.Value) error { return io.EOF }

func TestNestedUoWCoalescesPolicyVersionAndOutbox(t *testing.T) {
	store, state := newFakeUowStore(t, 10)
	unit := uow.New(store)
	ctx := domain.WithUser(domain.WithTenant(context.Background(), "t_1"), "u_admin")

	// Simulates OrgService.Move (outer Execute Policy:true) calling
	// GormOrgRepository.RewritePaths (Change) and Update (Change).
	res, err := unit.Execute(ctx, uow.Request{Action: "org.move", Affected: []string{"org_1"}, Policy: true}, func(txctx context.Context) (json.RawMessage, error) {
		if err := unit.Change(txctx, "org.rewrite_paths", []string{"/a", "/b"}, func(context.Context) error { return nil }); err != nil {
			return nil, err
		}
		if err := unit.Change(txctx, "org.update", []string{"org_1"}, func(context.Context) error { return nil }); err != nil {
			return nil, err
		}
		return json.RawMessage(`{"ok":true}`), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if state.versionBumps != 1 || res.Version != 11 {
		t.Fatalf("versionBumps=%d version=%d, want 1 bump to 11", state.versionBumps, res.Version)
	}
	if len(state.outbox) != 2 {
		t.Fatalf("outbox rows = %d, want 2 (1 audit + 1 policy)", len(state.outbox))
	}
	for _, row := range state.outbox {
		dc, err := mq.DecodeDomainChange(row.event.Payload, row.event.TenantID)
		if err != nil {
			t.Fatal(err)
		}
		if dc.Action != "org.move" || dc.Version != 11 || !dc.Reload {
			t.Fatalf("unexpected outbox domain change (%s): %+v", row.topic, dc)
		}
	}
}

func TestNestedUoWPropagatesPolicyOnlyOnCommittedSavepoint(t *testing.T) {
	store, state := newFakeUowStore(t, 5)
	unit := uow.New(store)
	ctx := domain.WithUser(domain.WithTenant(context.Background(), "t_1"), "u_admin")

	// Outer Record (Policy:false) catches a failing inner Change (Policy:true):
	// the rolled-back savepoint must NOT bump policy_version.
	injected := errors.New("inner failed")
	err := unit.Record(ctx, "branding.publish", []string{"t_1"}, func(txctx context.Context) error {
		innerErr := unit.Change(txctx, "child.policy", []string{"x"}, func(context.Context) error {
			return injected
		})
		if !errors.Is(innerErr, injected) {
			t.Fatalf("innerErr = %v, want %v", innerErr, injected)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if state.versionBumps != 0 || state.policyVersion != 5 {
		t.Fatalf("rolled-back inner Change bumped policy_version: bumps=%d ver=%d", state.versionBumps, state.policyVersion)
	}
	if len(state.outbox) != 1 || state.outbox[0].topic != "audit" {
		t.Fatalf("outbox = %+v, want single audit fact", state.outbox)
	}

	// Outer Execute (Policy:false) + committed inner Change (Policy:true)
	// (CreateWithOrgs + membership.Replace shape) bumps policy_version once.
	state.outbox = nil
	res, err := unit.Execute(ctx, uow.Request{Action: "user.create_with_orgs", Affected: []string{"u_1"}}, func(txctx context.Context) (json.RawMessage, error) {
		if err := unit.Change(txctx, "membership.replace", []string{"u_1"}, func(context.Context) error { return nil }); err != nil {
			return nil, err
		}
		return json.RawMessage(`{"id":"u_1"}`), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if state.versionBumps != 1 || res.Version != 6 || len(state.outbox) != 2 {
		t.Fatalf("bumps=%d ver=%d outbox=%d, want 1 / 6 / 2", state.versionBumps, res.Version, len(state.outbox))
	}
}

func TestNestedUoWRejectsUnsupportedInnerReceiptAuditOrForeignTenant(t *testing.T) {
	store, _ := newFakeUowStore(t, 1)
	unit := uow.New(store)
	ctx := domain.WithUser(domain.WithTenant(context.Background(), "t_1"), "u_admin")

	err := unit.Record(ctx, "outer", []string{"x"}, func(txctx context.Context) error {
		if _, err := unit.Execute(txctx, uow.Request{
			Action: "inner", OperationID: "op_1", Input: json.RawMessage("{}"),
		}, func(context.Context) (json.RawMessage, error) { return nil, nil }); !errors.Is(err, uow.ErrNestedOperationUnsupported) {
			t.Fatalf("inner OperationID err = %v, want ErrNestedOperationUnsupported", err)
		}
		if _, err := unit.Execute(txctx, uow.Request{
			Action: "inner", Audit: &uow.AuditFact{Resource: "r", Outcome: "success"},
		}, func(context.Context) (json.RawMessage, error) { return nil, nil }); !errors.Is(err, uow.ErrNestedOperationUnsupported) {
			t.Fatalf("inner Audit err = %v, want ErrNestedOperationUnsupported", err)
		}
		foreign := domain.WithTenant(txctx, "t_other")
		if err := unit.Change(foreign, "inner", []string{"x"}, func(context.Context) error { return nil }); !errors.Is(err, db.ErrTenantMismatch) {
			t.Fatalf("foreign tenant err = %v, want ErrTenantMismatch", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

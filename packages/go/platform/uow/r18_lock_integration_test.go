package uow_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func holdTenantAuthorityLock(t *testing.T, gdb *gorm.DB, tenantID string) func() {
	t.Helper()
	tx := gdb.Begin()
	if tx.Error != nil {
		t.Fatal(tx.Error)
	}
	var tenant domain.Tenant
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&tenant, "id = ?", tenantID).Error; err != nil {
		_ = tx.Rollback().Error
		t.Fatal(err)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			if err := tx.Commit().Error; err != nil {
				t.Errorf("release tenant lock: %v", err)
			}
		})
	}
}

func setDisplayName(txctx context.Context, store *db.Store, uid, name string) error {
	q, err := db.QueryTenant(txctx, store)
	if err != nil {
		return err
	}
	return q.Model(&domain.User{}).Where("id = ?", uid).Update("display_name", name).Error
}

// TestR18NonPolicyWriteDoesNotWaitForTenantLock proves the UoW lock is
// conditional: a held tenant authority row lock no longer blocks audit-only
// Record/Execute writes, which previously serialized every same-tenant write.
func TestR18NonPolicyWriteDoesNotWaitForTenantLock(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	ctx = domain.WithUser(ctx, uid)
	store := db.New(gdb)
	unit := uow.New(store)
	var before domain.Tenant
	if err := gdb.First(&before, "id = ?", tid).Error; err != nil {
		t.Fatal(err)
	}
	release := holdTenantAuthorityLock(t, gdb, tid)
	defer release()

	done := make(chan error, 1)
	start := time.Now()
	go func() {
		done <- unit.Record(ctx, "r18.record", []string{uid}, func(txctx context.Context) error {
			return setDisplayName(txctx, store, uid, "recorded-under-lock")
		})
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("non-policy Record: %v", err)
		}
		t.Logf("non-policy Record completed in %s while tenant row lock was held", time.Since(start))
	case <-time.After(2 * time.Second):
		release()
		<-done
		t.Fatal("non-policy Record waited for the tenant authority row lock")
	}

	doneExecute := make(chan error, 1)
	go func() {
		_, err := unit.Execute(ctx, uow.Request{Action: "r18.execute"}, func(txctx context.Context) (json.RawMessage, error) {
			return nil, setDisplayName(txctx, store, uid, "executed-under-lock")
		})
		doneExecute <- err
	}()
	select {
	case err := <-doneExecute:
		if err != nil {
			t.Fatalf("non-policy Execute: %v", err)
		}
	case <-time.After(2 * time.Second):
		release()
		<-doneExecute
		t.Fatal("non-policy Execute waited for the tenant authority row lock")
	}
	release()

	var after domain.Tenant
	if err := gdb.First(&after, "id = ?", tid).Error; err != nil {
		t.Fatal(err)
	}
	if after.PolicyVersion != before.PolicyVersion {
		t.Fatalf("non-policy writes bumped policy_version: %d -> %d", before.PolicyVersion, after.PolicyVersion)
	}
	rows := outboxRows(t, gdb, tid)
	if len(rows) != 2 {
		t.Fatalf("outbox rows = %d, want 2 audit facts", len(rows))
	}
	for _, row := range rows {
		if row.Topic != "audit" {
			t.Fatalf("non-policy write emitted %q topic", row.Topic)
		}
	}
}

// TestR18PolicyAndSerializedTransactionsStillWaitForTenantLock proves policy
// changes, conditional changes, explicitly serialized operations and operation
// receipts keep the tenant authority row lock and therefore remain serialized.
func TestR18PolicyAndSerializedTransactionsStillWaitForTenantLock(t *testing.T) {
	tests := []struct {
		name string
		run  func(ctx context.Context, unit *uow.Store, store *db.Store, uid string) error
	}{
		{
			name: "change",
			run: func(ctx context.Context, unit *uow.Store, store *db.Store, uid string) error {
				return unit.Change(ctx, "r18.change", []string{uid}, func(txctx context.Context) error {
					return setDisplayName(txctx, store, uid, "change")
				})
			},
		},
		{
			name: "execute when",
			run: func(ctx context.Context, unit *uow.Store, store *db.Store, uid string) error {
				_, err := unit.ExecuteWhen(ctx, uow.Request{Action: "r18.when", Affected: []string{uid}}, func(txctx context.Context) (bool, json.RawMessage, error) {
					return true, nil, setDisplayName(txctx, store, uid, "when")
				})
				return err
			},
		},
		{
			name: "serialize flag",
			run: func(ctx context.Context, unit *uow.Store, store *db.Store, uid string) error {
				_, err := unit.Execute(ctx, uow.Request{Action: "r18.serialize", Affected: []string{uid}, Serialize: true}, func(txctx context.Context) (json.RawMessage, error) {
					return nil, setDisplayName(txctx, store, uid, "serialize")
				})
				return err
			},
		},
		{
			name: "operation receipt without policy",
			run: func(ctx context.Context, unit *uow.Store, store *db.Store, uid string) error {
				_, err := unit.Execute(ctx, uow.Request{
					Action: "r18.op", Affected: []string{uid}, OperationID: "r18-op", Input: json.RawMessage(`{"uid":"` + uid + `"}`),
				}, func(txctx context.Context) (json.RawMessage, error) {
					return json.RawMessage(`{"ok":true}`), setDisplayName(txctx, store, uid, "op")
				})
				return err
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gdb, ctx, tid, uid := dbtest.New(t)
			ctx = domain.WithUser(ctx, uid)
			store := db.New(gdb)
			unit := uow.New(store)
			release := holdTenantAuthorityLock(t, gdb, tid)
			defer release()

			done := make(chan error, 1)
			go func() { done <- tt.run(ctx, unit, store, uid) }()
			select {
			case err := <-done:
				release()
				t.Fatalf("transaction completed while tenant row lock was held (err=%v)", err)
			case <-time.After(200 * time.Millisecond):
			}
			release()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("transaction failed after lock release: %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("transaction did not complete after tenant row lock was released")
			}
		})
	}
}

// TestR18ConcurrentRevocationsKeepVersionAndOutboxAtomic mixes concurrent
// policy revocations with audit-only writes and verifies policy_version and
// outbox policy hints remain linear, while one failing revocation leaves no
// partial version or durable fact.
func TestR18ConcurrentRevocationsKeepVersionAndOutboxAtomic(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	ctx = domain.WithUser(ctx, uid)
	store := db.New(gdb)
	unit := uow.New(store)
	var before domain.Tenant
	if err := gdb.First(&before, "id = ?", tid).Error; err != nil {
		t.Fatal(err)
	}
	const policyWrites = 10
	const records = 10
	injected := errors.New("r18 injected policy failure")
	start := time.Now()
	var wg sync.WaitGroup
	errs := make(chan error, policyWrites+records)
	for i := 0; i < policyWrites; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i == policyWrites-1 {
				err := unit.Change(ctx, "r18.revoke.fail", []string{uid}, func(txctx context.Context) error {
					if err := setDisplayName(txctx, store, uid, "must-roll-back"); err != nil {
						return err
					}
					return injected
				})
				if !errors.Is(err, injected) {
					errs <- fmt.Errorf("failing revocation err = %v", err)
				}
				return
			}
			var err error
			if i%2 == 0 {
				err = unit.Change(ctx, fmt.Sprintf("r18.revoke.%d", i), []string{uid}, func(txctx context.Context) error {
					return setDisplayName(txctx, store, uid, fmt.Sprintf("revoke-%d", i))
				})
			} else {
				_, err = unit.ExecuteWhen(ctx, uow.Request{Action: fmt.Sprintf("r18.revoke.%d", i), Affected: []string{uid}}, func(txctx context.Context) (bool, json.RawMessage, error) {
					return true, nil, setDisplayName(txctx, store, uid, fmt.Sprintf("revoke-%d", i))
				})
			}
			errs <- err
		}()
	}
	for i := 0; i < records; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- unit.Record(ctx, fmt.Sprintf("r18.record.%d", i), []string{uid}, func(txctx context.Context) error {
				return setDisplayName(txctx, store, uid, fmt.Sprintf("record-%d", i))
			})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("R18 mix: %d policy changes + %d audit-only writes in %s", policyWrites, records, time.Since(start))
	var after domain.Tenant
	if err := gdb.First(&after, "id = ?", tid).Error; err != nil {
		t.Fatal(err)
	}
	wantVersion := before.PolicyVersion + policyWrites - 1
	if after.PolicyVersion != wantVersion {
		t.Fatalf("policy_version = %d, want %d", after.PolicyVersion, wantVersion)
	}
	rows := outboxRows(t, gdb, tid)
	policyHints := 0
	auditFacts := 0
	versions := make(map[int64]bool, policyWrites-1)
	for _, row := range rows {
		env := envelopeOf(t, row)
		switch row.Topic {
		case "policy":
			policyHints++
			change, err := mq.DecodeDomainChange(env.Payload, tid)
			if err != nil {
				t.Fatal(err)
			}
			if change.Action == "r18.revoke.fail" {
				t.Fatal("failed revocation committed a policy hint")
			}
			if versions[change.Version] {
				t.Fatalf("duplicate policy hint version %d", change.Version)
			}
			versions[change.Version] = true
		case "audit":
			auditFacts++
			change, err := mq.DecodeDomainChange(env.Payload, tid)
			if err != nil {
				t.Fatal(err)
			}
			if change.Action == "r18.revoke.fail" {
				t.Fatal("failed revocation committed an audit fact")
			}
		default:
			t.Fatalf("unexpected outbox topic %q", row.Topic)
		}
	}
	if policyHints != policyWrites-1 {
		t.Fatalf("policy hints = %d, want %d", policyHints, policyWrites-1)
	}
	if auditFacts != policyWrites-1+records {
		t.Fatalf("audit facts = %d, want %d", auditFacts, policyWrites-1+records)
	}
	for v := before.PolicyVersion + 1; v <= wantVersion; v++ {
		if !versions[v] {
			t.Fatalf("missing policy hint version %d (got %v)", v, versions)
		}
	}
	var user domain.User
	if err := gdb.First(&user, "id = ?", uid).Error; err != nil {
		t.Fatal(err)
	}
	if user.DisplayName == "must-roll-back" {
		t.Fatal("failed revocation committed partial user data")
	}
}

// TestR18ConcurrentOperationIDWithoutPolicyReplaysOnce keeps the idempotency
// guarantee for non-policy recoverable operations: concurrent duplicates run
// fn once and all callers observe the saved result.
func TestR18ConcurrentOperationIDWithoutPolicyReplaysOnce(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	ctx = domain.WithUser(ctx, uid)
	store := db.New(gdb)
	unit := uow.New(store)
	req := uow.Request{
		Action: "r18.recover", Affected: []string{uid},
		OperationID: "r18-recover-1", Input: json.RawMessage(`{"target":"user"}`),
	}
	var count int64
	var mu sync.Mutex
	fn := func(txctx context.Context) (json.RawMessage, error) {
		mu.Lock()
		count++
		mu.Unlock()
		if err := setDisplayName(txctx, store, uid, "recovered-once"); err != nil {
			return nil, err
		}
		return json.RawMessage(`{"recovered":true}`), nil
	}
	const total = 8
	var wg sync.WaitGroup
	errs := make(chan error, total)
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := unit.Execute(ctx, req, fn)
			if err == nil && string(res.Value) != `{"recovered":true}` {
				err = errors.New("result changed")
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if count != 1 {
		t.Fatalf("operation executed %d times, want 1", count)
	}
	var before, after domain.Tenant
	if err := gdb.First(&before, "id = ?", tid).Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.First(&after, "id = ?", tid).Error; err != nil {
		t.Fatal(err)
	}
	if after.PolicyVersion != before.PolicyVersion {
		t.Fatalf("non-policy operation bumped policy_version: %d -> %d", before.PolicyVersion, after.PolicyVersion)
	}
}

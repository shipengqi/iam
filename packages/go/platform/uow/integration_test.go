package uow_test

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"gorm.io/gorm"
)

func TestB3AtomicCommitAndRollback(t *testing.T) {
	for _, step := range []string{"data", "version", "outbox", "operation"} {
		t.Run(step, func(t *testing.T) {
			gdb, ctx, tid, uid := dbtest.New(t)
			ctx = domain.WithUser(ctx, uid)
			store := db.New(gdb)
			unit := uow.New(store)
			var before domain.User
			gdb.First(&before, "id = ?", uid)
			var tenant domain.Tenant
			gdb.First(&tenant, "id = ?", tid)
			injected := errors.New("injected " + step)
			callback := "b3-fail-" + step
			if step == "version" {
				if err := gdb.Callback().Update().Before("gorm:update").Register(callback, func(tx *gorm.DB) {
					if tx.Statement.Table == "tenants" {
						tx.AddError(injected)
					}
				}); err != nil {
					t.Fatal(err)
				}
				defer gdb.Callback().Update().Remove(callback)
			} else if step != "data" {
				table := map[string]string{"outbox": "outbox_events", "operation": "operation_records"}[step]
				if err := gdb.Callback().Create().Before("gorm:create").Register(callback, func(tx *gorm.DB) {
					if tx.Statement.Table == table {
						tx.AddError(injected)
					}
				}); err != nil {
					t.Fatal(err)
				}
				defer gdb.Callback().Create().Remove(callback)
			}
			request := uow.Request{Action: "credential.test", Policy: true, OperationID: "same-request", Input: json.RawMessage("{\"user\":\"test\"}")}
			mutate := func(ctx context.Context) (json.RawMessage, error) {
				q, err := db.QueryTenant(ctx, store)
				if err != nil {
					return nil, err
				}
				if err := q.Model(&domain.User{}).Where("id = ?", uid).UpdateColumn("credential_version", gorm.Expr("credential_version + 1")).Error; err != nil {
					return nil, err
				}
				if step == "data" {
					return nil, injected
				}
				return json.RawMessage("{\"committed\":true}"), nil
			}
			if _, err := unit.Execute(ctx, request, mutate); !errors.Is(err, injected) {
				t.Fatalf("expected injected failure, got %v", err)
			}
			var after domain.User
			gdb.First(&after, "id = ?", uid)
			var current domain.Tenant
			gdb.First(&current, "id = ?", tid)
			if after.CredentialVersion != before.CredentialVersion || current.PolicyVersion != tenant.PolicyVersion {
				t.Fatal("partial data/version commit")
			}
			for _, table := range []string{"outbox_events", "operation_records"} {
				var n int64
				if err := gdb.Table(table).Where("tenant_id = ?", tid).Count(&n).Error; err != nil || n != 0 {
					t.Fatalf("partial %s commit: %d %v", table, n, err)
				}
			}
		})
	}
}

func TestB3ConcurrentOperationRecovery(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	ctx = domain.WithUser(ctx, uid)
	store := db.New(gdb)
	unit := uow.New(store)
	req := uow.Request{Action: "credential.advance", Policy: true, OperationID: "recover-1", Input: json.RawMessage("{\"target\":\"user\",\"number\":9007199254740992}")}
	var calls atomic.Int32
	fn := func(ctx context.Context) (json.RawMessage, error) {
		calls.Add(1)
		q, err := db.QueryTenant(ctx, store)
		if err != nil {
			return nil, err
		}
		if err := q.Model(&domain.User{}).Where("id = ?", uid).UpdateColumn("credential_version", gorm.Expr("credential_version + 1")).Error; err != nil {
			return nil, err
		}
		return json.RawMessage("{\"generation\":2,\"result_id\":\"stable\"}"), nil
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := unit.Execute(ctx, req, fn)
			if err == nil && string(r.Value) != "{\"generation\":2,\"result_id\":\"stable\"}" {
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
	if calls.Load() != 1 {
		t.Fatalf("operation executed %d times", calls.Load())
	}
	var user domain.User
	if err := gdb.First(&user, "id = ?", uid).Error; err != nil || user.CredentialVersion != 2 {
		t.Fatal("credential generation incremented again")
	}
	var n int64
	gdb.Model(&uow.Outbox{}).Where("tenant_id = ?", tid).Count(&n)
	// A policy change commits its policy hint and its audit fact, both once.
	if n != 2 {
		t.Fatalf("durable events = %d, want policy hint + audit fact", n)
	}
	req.Input = json.RawMessage("{\"number\":9007199254740992, \"target\":\"user\"}")
	if r, err := unit.Execute(ctx, req, fn); err != nil || !r.Replayed {
		t.Fatal("canonical retry did not recover")
	}
	req.Input = json.RawMessage("{\"number\":9007199254740993, \"target\":\"user\"}")
	if _, err := unit.Execute(ctx, req, fn); !errors.Is(err, uow.ErrOperationConflict) {
		t.Fatalf("changed intent accepted: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatal("conflict ran mutation")
	}
	foreign := domain.WithIdentityTenant(ctx, "different-identity")
	if r, err := unit.Execute(foreign, req, fn); err != nil || r.Replayed {
		t.Fatal("identity domains shared operation receipt")
	}
}

func TestB3NestedTransactionTenantGuard(t *testing.T) {
	gdb, ctx, _, uid := dbtest.New(t)
	store := db.New(gdb)
	injected := errors.New("inner failure")
	if err := store.Within(ctx, nil, func(txctx context.Context) error {
		if _, err := db.QueryTenant(domain.WithTenant(txctx, "foreign"), store); !errors.Is(err, db.ErrTenantMismatch) {
			return errors.New("transaction allowed foreign tenant")
		}
		err := store.Within(txctx, nil, func(inner context.Context) error {
			q, _ := db.QueryTenant(inner, store)
			if err := q.Model(&domain.User{}).Where("id = ?", uid).Update("display_name", "rolled back").Error; err != nil {
				return err
			}
			return injected
		})
		if !errors.Is(err, injected) {
			return err
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var user domain.User
	gdb.First(&user, "id = ?", uid)
	if user.DisplayName == "rolled back" {
		t.Fatal("inner savepoint committed")
	}
}

func TestB3CompoundOperationReportsFinalCommittedVersion(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	ctx = domain.WithUser(ctx, uid)
	store := db.New(gdb)
	unit := uow.New(store)
	var before domain.Tenant
	if err := gdb.First(&before, "id = ?", tid).Error; err != nil {
		t.Fatal(err)
	}
	result, err := unit.Execute(ctx, uow.Request{Action: "compound", OperationID: "one-operation", Input: json.RawMessage("{}")}, func(ctx context.Context) (json.RawMessage, error) {
		err := unit.Change(ctx, "child-policy-change", []string{uid}, func(ctx context.Context) error {
			q, err := db.QueryTenant(ctx, store)
			if err != nil {
				return err
			}
			return q.Model(&domain.User{}).Where("id = ?", uid).Update("display_name", "compound result").Error
		})
		return json.RawMessage("{\"saved\":true}"), err
	})
	if err != nil {
		t.Fatal(err)
	}
	var after domain.Tenant
	if err := gdb.First(&after, "id = ?", tid).Error; err != nil {
		t.Fatal(err)
	}
	if result.Version != after.PolicyVersion || result.Version != before.PolicyVersion+1 {
		t.Fatal("operation labeled an earlier version than its committed child policy change")
	}
	var receipt uow.Operation
	if err := gdb.Where("tenant_id = ?", tid).First(&receipt).Error; err != nil || receipt.PolicyVersion != after.PolicyVersion {
		t.Fatal("recovery receipt lost final committed version")
	}
}

// A native audit fact may accompany a policy change, but it must never replace
// the policy hint: both durable events and the version bump commit together.
func TestNativeAuditStillCommitsPolicyHint(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	ctx = domain.WithUser(ctx, uid)
	store := db.New(gdb)
	var before domain.User
	if err := gdb.First(&before, "id = ?", uid).Error; err != nil {
		t.Fatal(err)
	}
	var beforeTenant domain.Tenant
	if err := gdb.First(&beforeTenant, "id = ?", tid).Error; err != nil {
		t.Fatal(err)
	}
	request := uow.Request{
		Action: "policy.change", Policy: true, OperationID: "native-audit", Input: json.RawMessage("{}"),
		Audit: &uow.AuditFact{
			Resource: "account", Outcome: "success",
			Details: map[string]any{"reason": "test"}, IP: "203.0.113.7", UserAgent: "ua-test",
		},
	}
	_, err := uow.New(store).Execute(ctx, request, func(txctx context.Context) (json.RawMessage, error) {
		q, err := db.QueryTenant(txctx, store)
		if err != nil {
			return nil, err
		}
		return nil, q.Model(&domain.User{}).Where("id = ?", uid).UpdateColumn("credential_version", gorm.Expr("credential_version + 1")).Error
	})
	if err != nil {
		t.Fatalf("execute policy change with native audit: %v", err)
	}
	var after domain.User
	if err := gdb.First(&after, "id = ?", uid).Error; err != nil {
		t.Fatal(err)
	}
	if after.CredentialVersion != before.CredentialVersion+1 {
		t.Fatal("policy mutation did not commit data")
	}
	var afterTenant domain.Tenant
	if err := gdb.First(&afterTenant, "id = ?", tid).Error; err != nil {
		t.Fatal(err)
	}
	if afterTenant.PolicyVersion != beforeTenant.PolicyVersion+1 {
		t.Fatalf("policy_version = %d, want %d", afterTenant.PolicyVersion, beforeTenant.PolicyVersion+1)
	}
	rows := outboxRows(t, gdb, tid)
	if len(rows) != 2 {
		t.Fatalf("outbox rows = %d, want policy hint + native audit fact", len(rows))
	}
	byTopic := make(map[string]uow.Outbox, len(rows))
	for _, row := range rows {
		byTopic[row.Topic] = row
	}
	hint, ok := byTopic["policy"]
	if !ok {
		t.Fatalf("missing policy hint: %+v", rows)
	}
	audit, ok := byTopic["audit"]
	if !ok {
		t.Fatalf("missing native audit fact: %+v", rows)
	}
	if hint.ID == audit.ID {
		t.Fatal("policy hint and audit fact share one event ID")
	}
	if got := envelopeOf(t, hint).Type; got != mq.EventPolicyChanged {
		t.Fatalf("policy hint type = %q", got)
	}
	auditEnvelope := envelopeOf(t, audit)
	if auditEnvelope.Type != mq.EventAuditLogged {
		t.Fatalf("audit fact type = %q", auditEnvelope.Type)
	}
	var event notify.AuditEvent
	if err := json.Unmarshal(auditEnvelope.Payload, &event); err != nil {
		t.Fatal(err)
	}
	if event.Action != "policy.change" || event.ActorID != uid || event.Resource != "account" ||
		event.Outcome != "success" || event.IP != "203.0.113.7" || event.UserAgent != "ua-test" ||
		event.Details["reason"] != "test" {
		t.Fatalf("native audit event = %+v", event)
	}
}

// TestPolicyChangeAlsoCommitsAuditFact covers CORE-10: the worker only consumes
// the audit topic, so a policy-changing transaction must commit an audit fact
// alongside its policy hint or the mutation never reaches audit_logs.
func TestPolicyChangeAlsoCommitsAuditFact(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	ctx = domain.WithUser(ctx, uid)
	store := db.New(gdb)
	unit := uow.New(store)
	if err := unit.Change(ctx, "rbac.grant", []string{"role_1"}, func(txctx context.Context) error {
		q, err := db.QueryTenant(txctx, store)
		if err != nil {
			return err
		}
		return q.Model(&domain.User{}).Where("id = ?", uid).Update("display_name", "policy change").Error
	}); err != nil {
		t.Fatal(err)
	}
	rows := outboxRows(t, gdb, tid)
	if len(rows) != 2 {
		t.Fatalf("outbox rows = %d, want policy hint + audit fact", len(rows))
	}
	byTopic := make(map[string]uow.Outbox, len(rows))
	for _, row := range rows {
		byTopic[row.Topic] = row
	}
	hint, ok := byTopic["policy"]
	if !ok {
		t.Fatalf("missing policy hint: %+v", rows)
	}
	audit, ok := byTopic["audit"]
	if !ok {
		t.Fatalf("policy change left no audit fact: %+v", rows)
	}
	if hint.ID == audit.ID {
		t.Fatal("policy hint and audit fact share one event ID")
	}
	hintEnvelope, auditEnvelope := envelopeOf(t, hint), envelopeOf(t, audit)
	if hintEnvelope.Type != mq.EventPolicyChanged {
		t.Fatalf("policy hint type = %q", hintEnvelope.Type)
	}
	if auditEnvelope.Type != mq.EventDomainChanged {
		t.Fatalf("audit fact type = %q", auditEnvelope.Type)
	}
	change, err := mq.DecodeDomainChange(auditEnvelope.Payload, auditEnvelope.TenantID)
	if err != nil {
		t.Fatal(err)
	}
	if change.Action != "rbac.grant" || !change.Reload || change.ActorID != uid {
		t.Fatalf("audit fact = %+v", change)
	}
	if len(change.Affected) != 1 || change.Affected[0] != "role_1" || change.TenantID != tid {
		t.Fatalf("audit fact target = %+v", change)
	}
}

// TestNonPolicyRecordCommitsOneAuditFact guards the other side: mutations that
// were already durable audit facts must not gain a second copy.
func TestNonPolicyRecordCommitsOneAuditFact(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	ctx = domain.WithUser(ctx, uid)
	store := db.New(gdb)
	if err := uow.New(store).Record(ctx, "user.lookup", []string{uid}, func(txctx context.Context) error {
		q, err := db.QueryTenant(txctx, store)
		if err != nil {
			return err
		}
		return q.Model(&domain.User{}).Where("id = ?", uid).Update("display_name", "recorded").Error
	}); err != nil {
		t.Fatal(err)
	}
	rows := outboxRows(t, gdb, tid)
	if len(rows) != 1 || rows[0].Topic != "audit" {
		t.Fatalf("outbox rows = %+v, want one audit fact", rows)
	}
	if envelope := envelopeOf(t, rows[0]); envelope.Type != mq.EventDomainChanged {
		t.Fatalf("audit fact type = %q", envelope.Type)
	}
}

// TestNestedUoWCoalescesVersionAndOutboxRealDB verifies against a real SQL
// database that an enclosing business UoW (e.g. OrgService.Move) coalesces
// nested repository Change calls into a single policy_version bump and one
// audit+policy outbox pair carrying the outer domain action.
func TestNestedUoWCoalescesVersionAndOutboxRealDB(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	ctx = domain.WithUser(ctx, uid)
	store := db.New(gdb)
	unit := uow.New(store)
	var before domain.Tenant
	if err := gdb.First(&before, "id = ?", tid).Error; err != nil {
		t.Fatal(err)
	}
	res, err := unit.Execute(ctx, uow.Request{Action: "org.move", Affected: []string{"org_1"}, Policy: true}, func(txctx context.Context) (json.RawMessage, error) {
		if err := unit.Change(txctx, "org.rewrite_paths", []string{"/a", "/b"}, func(context.Context) error { return nil }); err != nil {
			return nil, err
		}
		if err := unit.Change(txctx, "org.update", []string{"org_1"}, func(context.Context) error { return nil }); err != nil {
			return nil, err
		}
		return json.RawMessage(`{"moved":true}`), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var after domain.Tenant
	if err := gdb.First(&after, "id = ?", tid).Error; err != nil {
		t.Fatal(err)
	}
	if after.PolicyVersion != before.PolicyVersion+1 || res.Version != after.PolicyVersion {
		t.Fatalf("policy_version = %d (result %d), want %d", after.PolicyVersion, res.Version, before.PolicyVersion+1)
	}
	rows := outboxRows(t, gdb, tid)
	if len(rows) != 2 {
		t.Fatalf("outbox rows = %d, want 2 (1 audit + 1 policy)", len(rows))
	}
	for _, row := range rows {
		change, err := mq.DecodeDomainChange(envelopeOf(t, row).Payload, tid)
		if err != nil {
			t.Fatal(err)
		}
		if change.Action != "org.move" {
			t.Fatalf("outbox action = %q, want org.move", change.Action)
		}
	}
}

func outboxRows(t *testing.T, gdb *gorm.DB, tenantID string) []uow.Outbox {
	t.Helper()
	var rows []uow.Outbox
	if err := gdb.Where("tenant_id = ?", tenantID).Order("topic").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	return rows
}

func envelopeOf(t *testing.T, row uow.Outbox) mq.Event {
	t.Helper()
	var envelope mq.Event
	if err := json.Unmarshal([]byte(row.EventJSON), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.ID != row.ID || envelope.TenantID != row.TenantID {
		t.Fatalf("envelope identity = %+v, row = %+v", envelope, row)
	}
	return envelope
}

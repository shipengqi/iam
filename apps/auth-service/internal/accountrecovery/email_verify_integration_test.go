package accountrecovery

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/outbox"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"gorm.io/gorm"
)

type sqlVerifyFixture struct {
	service                 *Service
	database                *gorm.DB
	store                   *db.Store
	ctx                     context.Context
	tenantID, userID, token string
	email                   string
	before                  domain.User
	tenantVersion           int64
}

func newSQLVerify(t *testing.T) sqlVerifyFixture {
	t.Helper()
	gdb, ctx, tid, uid := dbtest.New(t)
	email := uid + "@example.com"
	if err := gdb.Model(&domain.User{}).Where("id = ?", uid).
		Updates(map[string]any{"email": email, "email_verified_at": nil}).Error; err != nil {
		t.Fatal(err)
	}
	store := db.New(gdb)
	users := usecase.NewGormUserStore(store)
	admission := tenantadmission.NewStubAdmission()
	admission.SetAdmitted(tenantadmission.NewAdmission(domain.DefaultTenantConfig(), "", 1))
	service := NewService(Deps{
		Users: users, Writer: users, Store: NewMemoryStore(), Completion: NewGormCompletion(store), Sessions: sso.NewMemoryStore(),
		Admission: admission, Throttle: allowThrottle{}, Captchas: allowCaptcha{}, PagesURL: "http://localhost:5173",
		Mailer: &mail.NoopMailer{}, Publisher: outbox.NewWriter(store), Auditor: notify.NewAuditor(&notify.NoopQueue{}),
		Renderer: mail.NewTemplateRenderer(), Brands: tenantbranding.StaticReader{Config: tenantbranding.Default(tid)},
	})
	fixture := sqlVerifyFixture{
		service: service, database: gdb, store: store, ctx: ctx,
		tenantID: tid, userID: uid, token: "verify-" + uid, email: email,
	}
	if err := gdb.First(&fixture.before, "id = ?", uid).Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.Model(&domain.Tenant{}).Where("id = ?", tid).Select("policy_version").Scan(&fixture.tenantVersion).Error; err != nil {
		t.Fatal(err)
	}
	if err := service.store.Issue(ctx, tid, PurposeEmailVerify, HashToken(fixture.token),
		encodeEmailVerifySubject(uid, email), VerifyTTL); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func (f sqlVerifyFixture) account(t *testing.T) domain.User {
	t.Helper()
	var user domain.User
	if err := f.database.First(&user, "id = ?", f.userID).Error; err != nil {
		t.Fatal(err)
	}
	return user
}

func (f sqlVerifyFixture) count(t *testing.T, table string) int64 {
	t.Helper()
	var n int64
	if err := f.database.Table(table).Where("tenant_id = ?", f.tenantID).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

func (f sqlVerifyFixture) assertVerifiedOnce(t *testing.T) {
	t.Helper()
	user := f.account(t)
	if user.EmailVerifiedAt == nil || user.Email != f.email {
		t.Fatal("email verification did not commit")
	}
	if user.Version != f.before.Version+1 {
		t.Fatalf("profile version = %d, want one bump from %d", user.Version, f.before.Version)
	}
	if user.CredentialVersion != f.before.CredentialVersion {
		t.Fatal("email verification changed credential generation")
	}
	if n := f.count(t, "operation_records"); n != 1 {
		t.Fatalf("verification receipts = %d", n)
	}
	var events []uow.Outbox
	if err := f.database.Where("tenant_id = ? AND topic = ?", f.tenantID, "audit").Find(&events).Error; err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("durable verification audit facts = %d", len(events))
	}
	var envelope mq.Event
	if err := json.Unmarshal([]byte(events[0].EventJSON), &envelope); err != nil {
		t.Fatal(err)
	}
	var fact notify.AuditEvent
	if err := json.Unmarshal(envelope.Payload, &fact); err != nil {
		t.Fatal(err)
	}
	if envelope.Type != mq.EventAuditLogged || fact.Resource != "account" || fact.Action != "account.email_verified" ||
		fact.Outcome != "success" || fact.ActorID != f.userID || fact.Details["identity_tenant_id"] != f.tenantID ||
		fact.Details["purpose"] != string(PurposeEmailVerify) || fact.Details["channel"] != "email" {
		t.Fatalf("incorrect verification audit identity or policy effect: %+v", fact)
	}
	affected, ok := fact.Details["affected"].([]any)
	if !ok || len(affected) != 1 || affected[0] != f.userID || fact.ID != envelope.ID {
		t.Fatal("audit lost its target or stable event identity")
	}
	var policyVersion int64
	if err := f.database.Model(&domain.Tenant{}).Where("id = ?", f.tenantID).Select("policy_version").Scan(&policyVersion).Error; err != nil {
		t.Fatal(err)
	}
	if policyVersion != f.tenantVersion {
		t.Fatal("email verification unexpectedly changed authorization policy version")
	}
	if n := f.count(t, "outbox_events"); n != 1 {
		t.Fatalf("unexpected durable delivery rows = %d", n)
	}
	var receipt uow.Operation
	if err := f.database.Where("tenant_id = ?", f.tenantID).First(&receipt).Error; err != nil {
		t.Fatal(err)
	}
	receiptBytes, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{f.token, f.email} {
		if strings.Contains(string(receiptBytes), secret) || strings.Contains(events[0].EventJSON, secret) {
			t.Fatal("verification receipt or audit fact persists token or email material")
		}
	}
}

func TestSQLVerifyEmailRollsBackEveryDurableStep(t *testing.T) {
	for _, step := range []string{"email_verified", "audit", "receipt"} {
		t.Run(step, func(t *testing.T) {
			f := newSQLVerify(t)
			callback := "verify-failure-" + step
			injected := errors.New("injected storage failure")
			if step == "email_verified" {
				if err := f.database.Callback().Update().Before("gorm:update").Register(callback, func(tx *gorm.DB) {
					if tx.Statement.Table == "users" {
						tx.AddError(injected)
					}
				}); err != nil {
					t.Fatal(err)
				}
			} else {
				table := map[string]string{"audit": "outbox_events", "receipt": "operation_records"}[step]
				if err := f.database.Callback().Create().Before("gorm:create").Register(callback, func(tx *gorm.DB) {
					if tx.Statement.Table != table {
						return
					}
					if table == "outbox_events" {
						row := reflect.Indirect(reflect.ValueOf(tx.Statement.Dest))
						if row.FieldByName("Topic").String() != "audit" {
							return
						}
					}
					tx.AddError(injected)
				}); err != nil {
					t.Fatal(err)
				}
			}
			err := f.service.VerifyEmail(f.ctx, f.token)
			if step == "email_verified" {
				_ = f.database.Callback().Update().Remove(callback)
			} else {
				_ = f.database.Callback().Create().Remove(callback)
			}
			assertRecoveryUnavailable(t, err)
			after := f.account(t)
			if after.EmailVerifiedAt != nil || after.Version != f.before.Version {
				t.Fatal("failed verification partially changed the account")
			}
			for _, table := range []string{"outbox_events", "operation_records"} {
				if n := f.count(t, table); n != 0 {
					t.Fatalf("rollback left %d rows in %s", n, table)
				}
			}
			if err := f.service.VerifyEmail(f.ctx, f.token); err != nil {
				t.Fatalf("same link after rollback: %v", err)
			}
			f.assertVerifiedOnce(t)
		})
	}
}

func TestSQLVerifyEmailSurvivesRestartAndLostResponse(t *testing.T) {
	f := newSQLVerify(t)
	f.service.completion = &uncertainVerifyCompletion{Completion: NewGormCompletion(f.store), loseResponse: true}
	assertRecoveryUnavailable(t, f.service.VerifyEmail(f.ctx, f.token))
	// Rebuild the persistence adapter with no process-local completion state.
	f.service.completion = NewGormCompletion(db.New(f.database))
	if err := f.service.VerifyEmail(f.ctx, f.token); err != nil {
		t.Fatalf("durable completion not recovered: %v", err)
	}
	f.assertVerifiedOnce(t)

	// Rebind after commit: replaying the old link must not verify the new address.
	rebound := "rebound-" + f.email
	if err := f.database.Model(&domain.User{}).Where("id = ?", f.userID).
		Updates(map[string]any{"email": rebound, "email_verified_at": nil}).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.service.VerifyEmail(f.ctx, f.token); err == nil {
		t.Fatal("old verification link verified the rebound email")
	}
	after := f.account(t)
	if after.Email != rebound || after.EmailVerifiedAt != nil {
		t.Fatal("rebound email was marked verified")
	}
	if n := f.count(t, "operation_records"); n != 1 {
		t.Fatal("replay after rebind changed completion state")
	}
	if n := f.count(t, "outbox_events"); n != 1 {
		t.Fatal("replay after rebind emitted another durable fact")
	}
}

func TestSQLVerifyEmailConcurrentReplicasCommitOnce(t *testing.T) {
	f := newSQLVerify(t)
	const replicas = 6
	results := make(chan error, replicas)
	var wg sync.WaitGroup
	for i := 0; i < replicas; i++ {
		// Each completion adapter is independent; only SQL holds the shared receipt.
		service := *f.service
		service.completion = NewGormCompletion(db.New(f.database))
		wg.Add(1)
		go func(service Service) { defer wg.Done(); results <- service.VerifyEmail(f.ctx, f.token) }(service)
	}
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	f.assertVerifiedOnce(t)
}

func TestSQLVerifyEmailRejectsRebindBeforeCommit(t *testing.T) {
	f := newSQLVerify(t)
	rebound := "rebound-" + f.email
	if err := f.database.Model(&domain.User{}).Where("id = ?", f.userID).
		Updates(map[string]any{"email": rebound, "email_verified_at": nil}).Error; err != nil {
		t.Fatal(err)
	}
	err := f.service.VerifyEmail(f.ctx, f.token)
	var api *response.APIError
	if !errors.As(err, &api) || api.Code != response.CodeValidation {
		t.Fatalf("old token after rebind = %v, want validation error", err)
	}
	after := f.account(t)
	if after.Email != rebound || after.EmailVerifiedAt != nil {
		t.Fatal("old token verified the rebound email")
	}
	if n := f.count(t, "operation_records"); n != 0 {
		t.Fatal("rejected rebind left a completion receipt")
	}
	if n := f.count(t, "outbox_events"); n != 0 {
		t.Fatal("rejected rebind left a durable fact")
	}
}

func TestSQLUpdateEmailVerifiedIsConditional(t *testing.T) {
	f := newSQLVerify(t)
	users := usecase.NewGormUserStore(f.store)
	rebound := "rebound-" + f.email
	if err := f.database.Model(&domain.User{}).Where("id = ?", f.userID).Update("email", rebound).Error; err != nil {
		t.Fatal(err)
	}
	if err := users.UpdateEmailVerified(f.ctx, f.tenantID, f.userID, f.email); !errors.Is(err, usecase.ErrEmailVerificationConflict) {
		t.Fatalf("stale email update = %v, want conflict", err)
	}
	if err := users.UpdateEmailVerified(f.ctx, f.tenantID, f.userID, rebound); err != nil {
		t.Fatalf("matching email update: %v", err)
	}
	if err := users.UpdateEmailVerified(f.ctx, f.tenantID, f.userID, rebound); !errors.Is(err, usecase.ErrEmailVerificationConflict) {
		t.Fatalf("repeat update = %v, want conflict", err)
	}
	user := f.account(t)
	if user.EmailVerifiedAt == nil {
		t.Fatal("matching update did not persist verification")
	}
}

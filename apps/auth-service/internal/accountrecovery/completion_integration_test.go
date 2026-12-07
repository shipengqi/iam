package accountrecovery

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/outbox"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
	"github.com/iam-platform/iam/packages/go/platform/passwordhistory"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"gorm.io/gorm"
)

type sqlRecoveryFixture struct {
	service                 *Service
	database                *gorm.DB
	store                   *db.Store
	ctx                     context.Context
	tenantID, userID, token string
	before                  domain.User
	tenantVersion           int64
}

func newSQLRecovery(t *testing.T) sqlRecoveryFixture {
	t.Helper()
	gdb, ctx, tid, uid := dbtest.New(t)
	hash, err := passwordhash.Default().Hash("Old!Pass123")
	if err != nil {
		t.Fatal(err)
	}
	if err := gdb.Model(&domain.User{}).Where("id = ?", uid).Updates(map[string]any{"password_hash": hash, "email": uid + "@example.com", "email_verified_at": time.Now()}).Error; err != nil {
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
		PasswordHistory: passwordhistory.New(passwordhistory.NewGormStore(store)),
	})
	fixture := sqlRecoveryFixture{service: service, database: gdb, store: store, ctx: ctx, tenantID: tid, userID: uid, token: "recovery-" + uid}
	if err := gdb.First(&fixture.before, "id = ?", uid).Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.Model(&domain.Tenant{}).Where("id = ?", tid).Select("policy_version").Scan(&fixture.tenantVersion).Error; err != nil {
		t.Fatal(err)
	}
	if err := service.store.Issue(ctx, tid, PurposePasswordReset, HashToken(fixture.token), uid, DefaultTTL); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func (f sqlRecoveryFixture) account(t *testing.T) domain.User {
	t.Helper()
	var user domain.User
	if err := f.database.First(&user, "id = ?", f.userID).Error; err != nil {
		t.Fatal(err)
	}
	return user
}

func (f sqlRecoveryFixture) count(t *testing.T, table string) int64 {
	t.Helper()
	var n int64
	if err := f.database.Table(table).Where("tenant_id = ?", f.tenantID).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

func (f sqlRecoveryFixture) assertCommittedOnce(t *testing.T) {
	t.Helper()
	user := f.account(t)
	if user.CredentialVersion != f.before.CredentialVersion+1 || !passwordhash.Default().Verify(user.PasswordHash, "New!Pass456") {
		t.Fatal("password and one generation advance did not commit together")
	}
	checker := credentialstate.New(f.store)
	if err := checker.Check(f.ctx, f.tenantID, f.userID, f.before.CredentialVersion); !errors.Is(err, credentialstate.ErrInvalid) {
		t.Fatalf("old authentication remains valid: %v", err)
	}
	if err := checker.Check(f.ctx, f.tenantID, f.userID, user.CredentialVersion); err != nil {
		t.Fatalf("new authentication was invalidated: %v", err)
	}
	history, err := passwordhistory.NewGormStore(f.store).List(f.ctx, f.tenantID, f.userID, 5)
	if err != nil || len(history) != 1 || history[0] != f.before.PasswordHash {
		t.Fatalf("history did not archive exactly the locked prior password: %v/%v", history, err)
	}
	if n := f.count(t, "operation_records"); n != 1 {
		t.Fatalf("completion receipts = %d", n)
	}
	var events []uow.Outbox
	if err := f.database.Where("tenant_id = ? AND topic = ?", f.tenantID, "audit").Find(&events).Error; err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("durable recovery audit facts = %d", len(events))
	}
	var envelope mq.Event
	if err := json.Unmarshal([]byte(events[0].EventJSON), &envelope); err != nil {
		t.Fatal(err)
	}
	var fact notify.AuditEvent
	if err := json.Unmarshal(envelope.Payload, &fact); err != nil {
		t.Fatal(err)
	}
	if envelope.Type != mq.EventAuditLogged || fact.Resource != "account" || fact.Action != "account.password_reset" || fact.Outcome != "success" || fact.ActorID != f.userID || fact.Details["identity_tenant_id"] != f.tenantID || fact.Details["purpose"] != string(PurposePasswordReset) || fact.Details["channel"] != "email" {
		t.Fatalf("incorrect recovery audit identity or policy effect: %+v", fact)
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
		t.Fatal("recovery unexpectedly changed authorization policy version")
	}
	var queued int64
	if err := f.database.Model(&uow.Outbox{}).Where("tenant_id = ? AND topic = ?", f.tenantID, "notification").Count(&queued).Error; err != nil {
		t.Fatal(err)
	}
	if queued != 1 {
		t.Fatalf("durable password-changed notifications = %d", queued)
	}
	var receipt uow.Operation
	if err := f.database.Where("tenant_id = ?", f.tenantID).First(&receipt).Error; err != nil {
		t.Fatal(err)
	}
	receiptBytes, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{f.token, "New!Pass456", user.PasswordHash, f.before.PasswordHash} {
		if strings.Contains(string(receiptBytes), secret) || strings.Contains(events[0].EventJSON, secret) {
			t.Fatal("recovery receipt or audit fact persists credential material")
		}
	}
}

func TestSQLRecoveryCompletionRollsBackEveryDurableStep(t *testing.T) {
	for _, step := range []string{"password", "history", "notification", "audit", "receipt"} {
		t.Run(step, func(t *testing.T) {
			f := newSQLRecovery(t)
			callback := "recovery-failure-" + step
			injected := errors.New("injected storage failure")
			if step == "password" {
				if err := f.database.Callback().Update().Before("gorm:update").Register(callback, func(tx *gorm.DB) {
					if tx.Statement.Table == "users" {
						tx.AddError(injected)
					}
				}); err != nil {
					t.Fatal(err)
				}
			} else {
				table := map[string]string{"history": "password_history", "notification": "outbox_events", "audit": "outbox_events", "receipt": "operation_records"}[step]
				if err := f.database.Callback().Create().Before("gorm:create").Register(callback, func(tx *gorm.DB) {
					if tx.Statement.Table == table {
						if table == "outbox_events" {
							row := reflect.Indirect(reflect.ValueOf(tx.Statement.Dest))
							topic := row.FieldByName("Topic").String()
							expectedTopic := "audit"
							if step == "notification" {
								expectedTopic = "notification"
							}
							if topic != expectedTopic {
								return
							}
						}
						tx.AddError(injected)
					}
				}); err != nil {
					t.Fatal(err)
				}
			}
			err := f.service.Reset(f.ctx, f.token, "New!Pass456")
			if step == "password" {
				_ = f.database.Callback().Update().Remove(callback)
			} else {
				_ = f.database.Callback().Create().Remove(callback)
			}
			assertRecoveryUnavailable(t, err)
			after := f.account(t)
			if after.PasswordHash != f.before.PasswordHash || after.CredentialVersion != f.before.CredentialVersion {
				t.Fatal("failed recovery partially changed password/generation")
			}
			for _, table := range []string{"password_history", "outbox_events", "operation_records"} {
				if n := f.count(t, table); n != 0 {
					t.Fatalf("rollback left %d rows in %s", n, table)
				}
			}
			if err := f.service.Reset(f.ctx, f.token, "New!Pass456"); err != nil {
				t.Fatalf("same link after rollback: %v", err)
			}
			f.assertCommittedOnce(t)
		})
	}
}

func TestSQLRecoveryCompletionSurvivesRestartAndLostResponse(t *testing.T) {
	f := newSQLRecovery(t)
	f.service.completion = &uncertainCompletion{Completion: f.service.completion, loseResponse: true}
	assertRecoveryUnavailable(t, f.service.Reset(f.ctx, f.token, "New!Pass456"))
	// Rebuild the persistence adapter with no process-local completion state.
	f.service.completion = NewGormCompletion(db.New(f.database))
	if err := f.service.Reset(f.ctx, f.token, "New!Pass456"); err != nil {
		t.Fatalf("durable completion not recovered: %v", err)
	}
	f.assertCommittedOnce(t)
	if err := f.service.Reset(f.ctx, f.token, "Another!Pass789"); err == nil {
		t.Fatal("completed token accepted a second password")
	}
	f.assertCommittedOnce(t)
}

func TestSQLRecoveryConcurrentReplicasCommitOnce(t *testing.T) {
	f := newSQLRecovery(t)
	const replicas = 6
	results := make(chan error, replicas)
	var wg sync.WaitGroup
	for i := 0; i < replicas; i++ {
		// Each completion adapter is independent; only SQL holds the shared receipt.
		service := *f.service
		replicaStore := db.New(f.database)
		service.completion = NewGormCompletion(replicaStore)
		service.passwordHistory = passwordhistory.New(passwordhistory.NewGormStore(replicaStore))
		wg.Add(1)
		go func(service Service) { defer wg.Done(); results <- service.Reset(f.ctx, f.token, "New!Pass456") }(service)
	}
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	f.assertCommittedOnce(t)
}

func TestSQLRecoveryReplayChecksAuthoritativeGeneration(t *testing.T) {
	f := newSQLRecovery(t)
	if err := f.service.Reset(f.ctx, f.token, "New!Pass456"); err != nil {
		t.Fatal(err)
	}
	if err := f.database.Model(&domain.User{}).Where("id = ?", f.userID).UpdateColumn("credential_version", gorm.Expr("credential_version + 1")).Error; err != nil {
		t.Fatal(err)
	}
	if err := f.service.Reset(f.ctx, f.token, "New!Pass456"); err == nil {
		t.Fatal("stale completion acknowledged after global invalidation")
	}
	if n := f.count(t, "operation_records"); n != 1 {
		t.Fatal("stale replay changed completion state")
	}
}

func TestSQLRecoveryPasswordHistoryRejectsReuseWithoutBurningLink(t *testing.T) {
	f := newSQLRecovery(t)
	if err := f.service.Reset(f.ctx, f.token, "New!Pass456"); err != nil {
		t.Fatal(err)
	}
	token := "second-" + f.token
	if err := f.service.store.Issue(f.ctx, f.tenantID, PurposePasswordReset, HashToken(token), f.userID, DefaultTTL); err != nil {
		t.Fatal(err)
	}
	if err := f.service.Reset(f.ctx, token, "Old!Pass123"); err == nil {
		t.Fatal("archived password reused")
	}
	if err := f.service.Reset(f.ctx, token, "Third!Pass789"); err != nil {
		t.Fatalf("history rejection burned link: %v", err)
	}
	after := f.account(t)
	if after.CredentialVersion != f.before.CredentialVersion+2 || !passwordhash.Default().Verify(after.PasswordHash, "Third!Pass789") {
		t.Fatal("second recovery did not complete")
	}
	if n := f.count(t, "password_history"); n != 2 {
		t.Fatalf("password history count=%d", n)
	}
}

func TestSQLRecoveryConcurrentDifferentInputsCommitOnlyOnePassword(t *testing.T) {
	f := newSQLRecovery(t)
	type result struct {
		password string
		err      error
	}
	results := make(chan result, 2)
	for _, password := range []string{"New!Pass456", "Second!Pass789"} {
		go func(password string) { results <- result{password, f.service.Reset(f.ctx, f.token, password)} }(password)
	}
	winner := ""
	for i := 0; i < 2; i++ {
		result := <-results
		if result.err == nil {
			if winner != "" {
				t.Fatal("one recovery credential changed two passwords")
			}
			winner = result.password
		}
	}
	user := f.account(t)
	if winner == "" || user.CredentialVersion != f.before.CredentialVersion+1 || !passwordhash.Default().Verify(user.PasswordHash, winner) {
		t.Fatal("concurrent completion did not establish exactly one password")
	}
	if n := f.count(t, "operation_records"); n != 1 {
		t.Fatalf("completion receipts = %d", n)
	}
}

func TestSQLRecoveryAuditUsesRecoveryOwnerInsteadOfCallerIdentity(t *testing.T) {
	f := newSQLRecovery(t)
	ctx := domain.WithUser(domain.WithIdentityTenant(f.ctx, "forged-realm"), "forged-subject")
	if err := f.service.Reset(ctx, f.token, "New!Pass456"); err != nil {
		t.Fatal(err)
	}
	f.assertCommittedOnce(t)
}

package selfservice_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion/completiontest"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/selfservice"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/passwordhistory"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"github.com/pquerna/otp/totp"
	"gorm.io/gorm"
)

// Real PG/MySQL: failure after factor writes must roll back both TOTP time
// steps, the generation and recovery batches, leaving the same request usable.
func TestGormSessionTOTPAtomicAudit(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	store := db.New(gdb)
	users := usecase.NewGormUserStore(store)
	secrets, err := mfa.NewGormSecretStore(store, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	factors := mfa.NewManager("IAM", secrets)
	sessions := sso.NewMemoryStore()
	adm := tenantadmission.NewStubAdmission()
	issuer, err := sessionissue.New(adm, sessions)
	if err != nil {
		t.Fatal(err)
	}
	mod := selfservice.New(selfservice.Deps{
		Admission: adm, Policy: &stubPolicy{factors: authn.Factors{Password: true, TOTP: true}},
		Completion: completiontest.New(users.GetByID, adm), Users: users,
		PasswordHistory: passwordhistory.New(passwordhistory.NewGormStore(store)),
		MFA:             factors, Transactions: selfservice.NewGormTransactions(store),
		Sessions: sessions, SessionIss: issuer, Limiter: ratelimit.NewNoop(),
	})
	active, err := factors.Enroll(ctx, tid, uid, uid)
	if err != nil {
		t.Fatal(err)
	}
	prior, _ := totp.GenerateCode(active.Secret, time.Now().Add(-30*time.Second))
	if err := factors.Confirm(ctx, tid, uid, prior); err != nil {
		t.Fatal(err)
	}
	user, err := users.GetByID(ctx, uid)
	if err != nil {
		t.Fatal(err)
	}
	ac := authn.NewContext(tid, uid, user.CredentialVersion, time.Now().UTC(), authn.MethodPassword)
	base, err := sessions.Create(domain.WithCredentialVersion(authn.WithContext(ctx, ac), user.CredentialVersion), tid, uid, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	fail := true
	const callback = "totp-fail-audit"
	if err := gdb.Callback().Create().Before("gorm:create").Register(callback, func(tx *gorm.DB) {
		if fail && tx.Statement.Table == "outbox_events" {
			tx.AddError(errors.New("injected audit failure"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	defer gdb.Callback().Create().Remove(callback)
	if _, err := mod.EnrollTOTP(ctx, base); apiCode(t, err) != response.CodeStateUnavailable {
		t.Fatalf("enroll failure: %v", err)
	}
	st, _ := factors.Status(ctx, tid, uid)
	if st.Pending || !st.Enabled {
		t.Fatalf("failed enroll persisted pending: %+v", st)
	}
	fail = false
	pending, err := mod.EnrollTOTP(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	currentCode, _ := totp.GenerateCode(active.Secret, time.Now())
	code, _ := totp.GenerateCode(pending.Secret, time.Now())
	fail = true
	if _, err := mod.ConfirmTOTP(ctx, base, currentCode, code, false); apiCode(t, err) != response.CodeStateUnavailable {
		t.Fatalf("confirm failure: %v", err)
	}
	after, err := users.GetByID(ctx, uid)
	if err != nil || after.CredentialVersion != user.CredentialVersion {
		t.Fatal("audit failure advanced generation")
	}
	secret, err := secrets.Get(ctx, tid, uid)
	if err != nil || secret != active.Secret {
		t.Fatal("audit failure revoked old factor")
	}
	st, err = factors.Status(ctx, tid, uid)
	if err != nil || !st.Pending || !st.Enabled || st.RecoveryCodesRemaining != 10 {
		t.Fatalf("failed confirmation changed batch: %+v %v", st, err)
	}
	if _, err := sessions.Get(ctx, tid, base.ID); err != nil {
		t.Fatal("failure retired session")
	}
	fail = false
	done, err := mod.ConfirmTOTP(ctx, base, currentCode, code, false)
	if err != nil {
		t.Fatalf("same codes after rollback: %v", err)
	}
	if done.Issued.Session.CredentialVersion != user.CredentialVersion+1 {
		t.Fatal("confirmation advanced generation more than once")
	}
	if _, err := sessions.Get(ctx, tid, base.ID); !errors.Is(err, sso.ErrNoSession) {
		t.Fatal("confirmation did not rotate session")
	}
	var rows []uow.Outbox
	if err := gdb.Where("tenant_id = ? AND topic = ?", tid, "audit").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("audit rows = %d, want enrollment + confirmation", len(rows))
	}
	actions := map[string]bool{}
	for _, row := range rows {
		var ev mq.Event
		if err := json.Unmarshal([]byte(row.EventJSON), &ev); err != nil {
			t.Fatal(err)
		}
		var audit struct {
			Action string `json:"action"`
		}
		if err := json.Unmarshal(ev.Payload, &audit); err != nil {
			t.Fatal(err)
		}
		actions[audit.Action] = true
		for _, secret := range append(pending.RecoveryCodes, pending.Secret, currentCode, code) {
			if strings.Contains(row.EventJSON, secret) {
				t.Fatal("audit leaked factor secret")
			}
		}
	}
	if !actions["account.mfa_enrolled"] || !actions["account.mfa_confirmed"] {
		t.Fatalf("audit actions: %v", actions)
	}
}

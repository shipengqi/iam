package selfservice_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/pquerna/otp/totp"
)

func TestSessionTOTPLifecycleAuditsAndRotates(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	base := f.createSession(t, f.now, authn.MethodPassword)
	other := f.createSession(t, f.now, authn.MethodPassword)
	enr, err := f.mod.EnrollTOTP(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	st, err := f.mfaMgr.Status(ctx, "t1", "u1")
	if err != nil || st.Enabled || !st.Pending || f.mfaStore.CredentialVersion("t1", "u1") != 1 {
		t.Fatalf("enrollment changed active generation: %+v %v", st, err)
	}
	code, _ := totp.GenerateCode(enr.Secret, time.Now())
	done, err := f.mod.ConfirmTOTP(ctx, base, "", code, true)
	if err != nil {
		t.Fatal(err)
	}
	next := done.Issued.Session
	if next.ID == base.ID || next.CredentialVersion != 2 || !next.AuthContext().Has(authn.MethodTOTP) || !next.AuthTime.Equal(base.AuthTime) {
		t.Fatalf("bad confirmed session: %+v", next)
	}
	for _, old := range []*sso.Session{base, other} {
		if _, err := f.sessions.Get(ctx, "t1", old.ID); !errors.Is(err, sso.ErrNoSession) {
			t.Fatalf("old session survived: %v", err)
		}
	}
	if _, err := f.sessions.Get(ctx, "t1", next.ID); err != nil {
		t.Fatal(err)
	}
	if len(f.tx.Events) != 2 || f.tx.Events[0].Action != "account.mfa_enrolled" || f.tx.Events[1].Action != "account.mfa_confirmed" {
		t.Fatalf("audit events: %+v", f.tx.Events)
	}
	body, _ := json.Marshal(f.tx.Events)
	for _, secret := range append(enr.RecoveryCodes, enr.Secret, code) {
		if strings.Contains(string(body), secret) {
			t.Fatal("audit contains factor secret")
		}
	}
}

func TestSessionTOTPRebindGuardsAndAuditFailure(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	active, _ := f.mfaMgr.Enroll(ctx, "t1", "u1", "alice")
	used, _ := totp.GenerateCode(active.Secret, time.Now().Add(-30*time.Second))
	if err := f.mfaMgr.Confirm(ctx, "t1", "u1", used); err != nil {
		t.Fatal(err)
	}
	f.users.users["u1"].CredentialVersion = 2
	base := f.createSession(t, f.now, authn.MethodPassword)
	pending, err := f.mod.EnrollTOTP(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	currentCode, _ := totp.GenerateCode(active.Secret, time.Now())
	code, _ := totp.GenerateCode(pending.Secret, time.Now())
	if _, err := f.mod.ConfirmTOTP(ctx, base, "", code, false); apiCode(t, err) != response.CodeValidation {
		t.Fatalf("missing old code: %v", err)
	}
	f.policy.allowed = []string{domain.OrgMFAFactorWebAuthn}
	if _, err := f.mod.ConfirmTOTP(ctx, base, currentCode, code, false); apiCode(t, err) != response.CodeValidation {
		t.Fatalf("factor policy: %v", err)
	}
	f.policy.allowed = nil
	f.tx.FailAudit = errors.New("audit unavailable")
	if _, err := f.mod.ConfirmTOTP(ctx, base, currentCode, code, false); apiCode(t, err) != response.CodeStateUnavailable {
		t.Fatalf("audit error: %v", err)
	}
	if f.mfaStore.CredentialVersion("t1", "u1") != 2 {
		t.Fatal("failed confirmation changed generation")
	}
	st, _ := f.mfaMgr.Status(ctx, "t1", "u1")
	if !st.Enabled || !st.Pending || st.RecoveryCodesRemaining != 10 {
		t.Fatalf("failed rebind changed factors: %+v", st)
	}
	if _, err := f.sessions.Get(ctx, "t1", base.ID); err != nil {
		t.Fatal("failed rebind retired session")
	}
	f.tx.FailAudit = nil
	// Policy and audit rejection must leave the current code usable.
	done, err := f.mod.ConfirmTOTP(ctx, base, currentCode, code, false)
	if err != nil || done.Issued.Session.CredentialVersion != 3 {
		t.Fatalf("rebind: %+v %v", done, err)
	}
	if len(f.tx.Events) != 2 {
		t.Fatalf("failed operations emitted audit: %+v", f.tx.Events)
	}
}

func TestTOTPEnrollmentRequiresRecentAuthoritativeEvidence(t *testing.T) {
	for _, mode := range []string{"stale", "future", "missing method", "stale generation", "foreign tenant", "inactive"} {
		t.Run(mode, func(t *testing.T) {
			f := newFixture(t)
			base := f.createSession(t, f.now, authn.MethodPassword)
			switch mode {
			case "stale":
				base.AuthTime = f.now.Add(-16 * time.Minute)
			case "future":
				base.AuthTime = f.now.Add(2 * time.Minute)
			case "missing method":
				base.Methods = nil
			case "stale generation":
				f.users.users["u1"].CredentialVersion++
			case "foreign tenant":
				f.users.users["u1"].TenantID = "t2"
			case "inactive":
				f.users.users["u1"].Status = domain.AccountSuspended
			}
			if _, err := f.mod.EnrollTOTP(context.Background(), base); apiCode(t, err) != response.CodeUnauthorized {
				t.Fatalf("enroll: %v", err)
			}
			if _, err := f.mod.ConfirmTOTP(context.Background(), base, "123456", "123456", false); apiCode(t, err) != response.CodeUnauthorized {
				t.Fatalf("confirm: %v", err)
			}
			st, _ := f.mfaMgr.Status(context.Background(), "t1", "u1")
			if st.Pending || st.Enabled || len(f.tx.Events) != 0 {
				t.Fatal("rejected enrollment mutated state")
			}
		})
	}
}

func TestAllSessionMutationsShareUserBudget(t *testing.T) {
	f := newFixture(t)
	base := f.createSession(t, f.now, authn.MethodPassword)
	ctx := context.Background()
	f.exhaustBudget(t)
	ops := map[string]func() error{
		"totp enroll":    func() error { _, e := f.mod.EnrollTOTP(ctx, base); return e },
		"totp confirm":   func() error { _, e := f.mod.ConfirmTOTP(ctx, base, "123456", "123456", false); return e },
		"step up":        func() error { _, e := f.mod.StepUp(ctx, base, "123456", false); return e },
		"disable":        func() error { _, e := f.mod.DisableTOTP(ctx, base, "123456", false); return e },
		"recovery codes": func() error { _, e := f.mod.RegenerateRecoveryCodes(ctx, base, "123456"); return e },
		"password":       func() error { _, e := f.mod.ChangePassword(ctx, base, "old", "new", false); return e },
		"passkey begin":  func() error { _, _, e := f.mod.BeginPasskeyRegistration(ctx, base); return e },
		"passkey finish": func() error {
			_, e := f.mod.FinishPasskeyRegistration(ctx, base, "ceremony", json.RawMessage(`{"id":"x"}`), false)
			return e
		},
		"passkey delete": func() error { _, e := f.mod.DeletePasskey(ctx, base, []byte("key"), false); return e },
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			if err := op(); apiCode(t, err) != response.CodeTooManyRequests {
				t.Fatalf("expected shared 429, got %v", err)
			}
		})
	}
	other := f.createSession(t, f.now, authn.MethodPassword)
	if _, err := f.mod.StepUp(ctx, other, "123456", false); apiCode(t, err) != response.CodeTooManyRequests {
		t.Fatalf("second session escaped budget: %v", err)
	}
	f.redis.Close()
	if _, err := f.mod.StepUp(ctx, base, "123456", false); apiCode(t, err) != response.CodeStateUnavailable {
		t.Fatalf("limiter fault: %v", err)
	}
}

func TestStepUpChecksCurrentPolicyAndPreservesOtherSessions(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	enr, _ := f.mfaMgr.Enroll(ctx, "t1", "u1", "alice")
	used, _ := totp.GenerateCode(enr.Secret, time.Now().Add(-30*time.Second))
	if err := f.mfaMgr.Confirm(ctx, "t1", "u1", used); err != nil {
		t.Fatal(err)
	}
	f.users.users["u1"].CredentialVersion = 2
	base := f.createSession(t, f.now.Add(-time.Hour), authn.MethodPassword)
	other := f.createSession(t, f.now, authn.MethodPassword)
	challenge, err := f.challenges.IssueTransaction(ctx, mfachallenge.Challenge{
		TenantID: "t1", UserID: "u1", CredentialVersion: 2, Purpose: mfachallenge.PurposeLogin,
		Methods: []string{authn.MethodPassword}, AuthTime: f.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	code, _ := totp.GenerateCode(enr.Secret, time.Now())
	f.policy.tenantRequireMFA = true
	done, err := f.mod.StepUp(ctx, base, code, false)
	if err != nil {
		t.Fatal(err)
	}
	if !done.Issued.Session.AuthContext().Has(authn.MethodTOTP) || !done.Issued.Session.AuthTime.Equal(base.AuthTime) || done.Issued.Session.CredentialVersion != 2 {
		t.Fatal("step up lost original evidence")
	}
	if _, err := f.sessions.Get(ctx, "t1", base.ID); !errors.Is(err, sso.ErrNoSession) {
		t.Fatal("step up did not rotate")
	}
	if stored, err := f.challenges.Inspect(ctx, challenge.Token); err != nil || stored.Verified {
		t.Fatalf("step up changed unrelated login transaction: %+v %v", stored, err)
	}
	if _, err := f.sessions.Get(ctx, "t1", other.ID); err != nil {
		t.Fatal("step up retired another device")
	}
	// Recovery evidence cannot satisfy normal MFA or rotate the session.
	if _, err := f.mod.StepUp(ctx, other, enr.RecoveryCodes[0], false); apiCode(t, err) != response.CodeMFARecoveryRequired {
		t.Fatalf("recovery upgraded session: %v", err)
	}
	if _, err := f.sessions.Get(ctx, "t1", other.ID); err != nil {
		t.Fatal("failed step up retired session")
	}
}

func TestSessionPasskeyPolicyLivesInModule(t *testing.T) {
	f := newFixture(t)
	base := f.createSession(t, f.now, authn.MethodPassword)
	f.policy.allowed = []string{domain.OrgMFAFactorTOTP}
	if _, _, err := f.mod.BeginPasskeyRegistration(context.Background(), base); apiCode(t, err) != response.CodeValidation {
		t.Fatalf("begin: %v", err)
	}
	if _, err := f.mod.FinishPasskeyRegistration(context.Background(), base, "ceremony", json.RawMessage(`{"id":"x"}`), false); apiCode(t, err) != response.CodeValidation {
		t.Fatalf("finish: %v", err)
	}
	if f.passkeys.beginCalls != 0 || f.passkeys.finishCalls != 0 || len(f.tx.Events) != 0 {
		t.Fatal("disallowed factor reached manager")
	}
}

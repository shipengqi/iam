package handler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type completionAuth struct {
	user        *domain.User
	userErr     error
	decision    authn.Decision
	userCalls   int
	decideCalls int
	decided     []authn.Context
}

func (a *completionAuth) UserByID(context.Context, string) (*domain.User, error) {
	a.userCalls++
	if a.userErr != nil {
		return nil, a.userErr
	}
	return a.user, nil
}

func (a *completionAuth) Decide(_ context.Context, subject authn.Context, _ bool) (authn.Decision, error) {
	a.decideCalls++
	a.decided = append(a.decided, subject)
	return a.decision, nil
}

func (a *completionAuth) AllowedFactors(context.Context, string, string) ([]string, error) {
	return []string{domain.OrgMFAFactorTOTP, domain.OrgMFAFactorWebAuthn}, nil
}

func (a *completionAuth) RecordLoginOnComplete(context.Context, string, time.Time) error { return nil }

type completionFactors struct {
	method       string
	verifyErr    error
	confirmErr   error
	onVerify     func()
	onConfirm    func()
	verifyCalls  int
	confirmCalls int
}

func (f *completionFactors) Verify(context.Context, string, string, string) error { return nil }
func (f *completionFactors) VerifyFactor(context.Context, string, string, string) (string, error) {
	f.verifyCalls++
	if f.onVerify != nil {
		f.onVerify()
	}
	return f.method, f.verifyErr
}
func (f *completionFactors) Enroll(context.Context, string, string, string) (*mfa.Enrollment, error) {
	return &mfa.Enrollment{}, nil
}
func (f *completionFactors) Confirm(context.Context, string, string, string) error {
	f.confirmCalls++
	if f.onConfirm != nil {
		f.onConfirm()
	}
	return f.confirmErr
}
func (f *completionFactors) Status(context.Context, string, string) (mfa.Status, error) {
	return mfa.Status{}, nil
}
func (f *completionFactors) VerifyTOTPOnly(context.Context, string, string, string) error {
	return nil
}

// recordingStore 只记录终结步骤的顺序，其余语义仍由真实内存 store 提供。
type recordingStore struct {
	mfachallenge.Store
	steps   *[]string
	markErr error
}

func (s *recordingStore) MarkVerified(ctx context.Context, token string, c mfachallenge.Challenge) error {
	*s.steps = append(*s.steps, "mark")
	if s.markErr != nil {
		return s.markErr
	}
	return s.Store.MarkVerified(ctx, token, c)
}

func (s *recordingStore) Clear(ctx context.Context, token string) error {
	*s.steps = append(*s.steps, "clear")
	return s.Store.Clear(ctx, token)
}

func (s *recordingStore) Reissue(ctx context.Context, c mfachallenge.Challenge) (mfachallenge.Issued, error) {
	*s.steps = append(*s.steps, "reissue")
	return s.Store.Reissue(ctx, c)
}

type completionFixture struct {
	complete   *mfaComplete
	completion *authcompletion.Module
	audit      *auditPublisher
	steps      *[]string
	auth       *completionAuth
	factors    *completionFactors
	challenges mfachallenge.Store
	issuer     *sessionissue.Issuer
	sessions   *sso.MemoryStore
	ticket     sessionTicket
	writer     *httptest.ResponseRecorder
}

func newCompletionFixture(t *testing.T) *completionFixture {
	t.Helper()
	auth := &completionAuth{
		user:     &domain.User{ID: "u1", TenantID: "t_1", Status: domain.AccountActive, CredentialVersion: 1, MFARequired: true},
		decision: authn.Decision{State: authn.StateCompleted, Assurance: authn.AssuranceMulti},
	}
	factors := &completionFactors{method: authn.MethodTOTP}
	base := mfachallenge.NewMemoryStore()
	steps := []string{}
	store := &recordingStore{Store: base, steps: &steps}
	sessions := sso.NewMemoryStore()
	issuer, err := sessionissue.New(tenantadmission.NewStubAdmission(), sessions)
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := issuer.Admit(context.Background(), "t_1")
	if err != nil {
		t.Fatal(err)
	}
	pub := &auditPublisher{}
	mod := authcompletion.New(auth, store).WithAuditor(notify.NewAuditor(pub))
	complete := newMFAComplete(mod, factors, store, issuer, "https://auth.example.com")
	return &completionFixture{
		complete: complete, completion: mod, audit: pub, steps: &steps, auth: auth, factors: factors,
		challenges: store, issuer: issuer, sessions: sessions, ticket: ticket,
		writer: httptest.NewRecorder(),
	}
}

func (f *completionFixture) challenge(t *testing.T, purpose string) (mfachallenge.Challenge, string) {
	t.Helper()
	c := mfachallenge.Challenge{
		TenantID: "t_1", UserID: "u1", Purpose: purpose,
		Methods: []string{authn.MethodPassword}, AuthTime: time.Now().UTC(),
		CredentialVersion: 1,
	}
	issued, err := f.challenges.IssueTransaction(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	return c, issued.Token
}

// TestMFACompleteOrdering 覆盖一次因子验证成功后的固定顺序：
// 权威 reload → Decide → MarkVerified → AuditLogin → deliver → Clear；失败时不得交付。
func TestMFACompleteOrdering(t *testing.T) {
	for _, tc := range []struct {
		name       string
		decision   authn.Decision
		markErr    error
		auditErr   error
		wantStatus int
		wantSteps  []string
		wantAudits int
	}{
		{
			name:       "complete marks and audits before delivery then clears",
			decision:   authn.Decision{State: authn.StateCompleted, Assurance: authn.AssuranceMulti},
			wantStatus: http.StatusOK,
			wantSteps:  []string{"mark", "clear"},
			wantAudits: 1,
		},
		{
			name:       "policy not complete never marks, audits or clears",
			decision:   authn.Decision{State: authn.StateNeedsEnrollment},
			wantStatus: http.StatusUnauthorized,
			wantSteps:  []string{},
			wantAudits: 0,
		},
		{
			name:       "mark failure stops before audit, delivery and clear",
			decision:   authn.Decision{State: authn.StateCompleted, Assurance: authn.AssuranceMulti},
			markErr:    response.NewAPIError(response.CodeStateUnavailable, "store down", nil),
			wantStatus: http.StatusServiceUnavailable,
			wantSteps:  []string{"mark"},
			wantAudits: 0,
		},
		{
			name:       "audit failure stops before delivery and preserves verified challenge for retry",
			decision:   authn.Decision{State: authn.StateCompleted, Assurance: authn.AssuranceMulti},
			auditErr:   errors.New("outbox down"),
			wantStatus: http.StatusServiceUnavailable,
			wantSteps:  []string{"mark"},
			wantAudits: 0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCompletionFixture(t)
			f.auth.decision = tc.decision
			f.challenges.(*recordingStore).markErr = tc.markErr
			f.audit.err = tc.auditErr
			_, token := f.challenge(t, mfachallenge.PurposeLogin)
			subject := authn.NewContext("t_1", "u1", 1, time.Now().UTC(), authn.MethodPassword).
				Verified(authn.MethodTOTP, time.Now().UTC(), false)
			delivery, err := f.complete.Complete(context.Background(), f.ticket,
				mfachallenge.Challenge{TenantID: "t_1", UserID: "u1"}, token, subject, false)
			if err != nil {
				response.Fail(f.writer, err)
			} else {
				writeLoginDelivery(f.writer, delivery, map[string]any{"verified": true})
			}
			if f.writer.Code != tc.wantStatus {
				t.Fatalf("status=%d body=%s", f.writer.Code, f.writer.Body.String())
			}
			if !reflect.DeepEqual(*f.steps, tc.wantSteps) {
				t.Fatalf("steps=%v, want %v", *f.steps, tc.wantSteps)
			}
			if len(f.audit.events) != tc.wantAudits {
				t.Fatalf("audit events = %d, want %d", len(f.audit.events), tc.wantAudits)
			}
			if f.auth.userCalls == 0 || f.auth.decideCalls == 0 {
				t.Fatalf("authoritative reload/decide missing: %+v", f.auth)
			}
		})
	}
}

// TestMFAVerifiedRetryCannotReconsumeFactor 守护：同一事务的重试只做签发。
func TestMFAVerifiedRetryCannotReconsumeFactor(t *testing.T) {
	f := newCompletionFixture(t)
	c, token := f.challenge(t, mfachallenge.PurposeLogin)
	verified := c
	verified.Verified = true
	verified.Methods = []string{authn.MethodPassword, authn.MethodTOTP}
	verified.AuthTime = time.Now().UTC()
	if err := f.challenges.MarkVerified(context.Background(), token, verified); err != nil {
		t.Fatal(err)
	}
	subject, decision, err := f.complete.Evidence(context.Background(), verified, "000000")
	if err != nil || !decision.Complete() || !reflect.DeepEqual(subject.Methods, verified.Methods) {
		t.Fatalf("verified retry evidence = %+v %+v %v", subject, decision, err)
	}
	if f.factors.verifyCalls != 0 {
		t.Fatalf("verified retry re-consumed a factor: %d calls", f.factors.verifyCalls)
	}
}

// TestMFACompletionPaths 覆盖受限确认、重签与准入门槛的三条显式路径。
func TestMFACompletionPaths(t *testing.T) {
	for _, tc := range []struct {
		name        string
		purpose     string
		wantStatus  int
		wantSteps   []string
		wantVerify  int
		wantConfirm int
		wantCookie  bool
	}{
		{
			name: "enrollment confirm completes transaction", purpose: mfachallenge.PurposeEnroll,
			wantStatus: http.StatusOK, wantSteps: []string{"mark", "clear"}, wantConfirm: 1, wantCookie: true,
		},
		{
			name: "step-up reissue never marks or clears", purpose: mfachallenge.PurposeLogin,
			wantStatus: http.StatusOK, wantSteps: []string{}, wantVerify: 1, wantCookie: true,
		},
		{
			name: "restricted confirm rejects login challenge", purpose: mfachallenge.PurposeLogin,
			wantStatus: http.StatusForbidden, wantSteps: []string{}, wantCookie: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCompletionFixture(t)
			c, token := f.challenge(t, tc.purpose)
			ctx := context.Background()
			switch tc.name {
			case "restricted confirm rejects login challenge":
				if err := f.complete.AllowEnrollment(c); err == nil {
					t.Fatal("login challenge must not allow enrollment")
				}
				// 直接调用以断言 ConfirmEnrollment 自身也执行门槛，而不是依赖 handler。
				if _, err := f.complete.ConfirmEnrollment(ctx, f.ticket, c, token, "123456", false); err == nil {
					t.Fatal("ConfirmEnrollment must enforce enrollment gating itself")
				} else {
					response.Fail(f.writer, err)
				}
			case "enrollment confirm completes transaction":
				delivery, err := f.complete.ConfirmEnrollment(ctx, f.ticket, c, token, "123456", false)
				if err != nil {
					response.Fail(f.writer, err)
				} else {
					writeLoginDelivery(f.writer, delivery, map[string]any{"verified": true})
				}
			case "step-up reissue never marks or clears":
				base := authn.NewContext("t_1", "u1", 1, time.Now().UTC(), authn.MethodPassword)
				sess, err := f.sessions.Create(domain.WithCredentialVersion(
					authn.WithContext(ctx, base), 1), "t_1", "u1", time.Hour)
				if err != nil {
					t.Fatal(err)
				}
				reissued, err := f.complete.ReissueStepUp(ctx, sess, "123456", false)
				if err != nil {
					response.Fail(f.writer, err)
				} else {
					writeReissuedSession(f.writer, reissued, map[string]any{"verified": true})
					if reissued.Issued.Session.ID == sess.ID {
						t.Fatal("step-up must rotate the session token")
					}
					if _, err := f.sessions.Get(ctx, "t_1", sess.ID); !errors.Is(err, sso.ErrNoSession) {
						t.Fatalf("previous session must be retired after step-up, got %v", err)
					}
					if _, err := f.sessions.Get(ctx, "t_1", reissued.Issued.Session.ID); err != nil {
						t.Fatalf("reissued session must be usable: %v", err)
					}
				}
			}
			if f.writer.Code != tc.wantStatus {
				t.Fatalf("status=%d body=%s", f.writer.Code, f.writer.Body.String())
			}
			if !reflect.DeepEqual(*f.steps, tc.wantSteps) {
				t.Fatalf("steps=%v, want %v", *f.steps, tc.wantSteps)
			}
			if f.factors.verifyCalls != tc.wantVerify || f.factors.confirmCalls != tc.wantConfirm {
				t.Fatalf("factor calls = %d confirm calls = %d", f.factors.verifyCalls, f.factors.confirmCalls)
			}
			cookie := false
			for _, ck := range f.writer.Result().Cookies() {
				if ck.Name == "iam_sso" && ck.Value != "" {
					cookie = true
				}
			}
			if cookie != tc.wantCookie {
				t.Fatalf("cookie present = %v, want %v", cookie, tc.wantCookie)
			}
		})
	}
}

func TestMFAEnrollmentConfirmationFailureDoesNotConsume(t *testing.T) {
	f := newCompletionFixture(t)
	c, token := f.challenge(t, mfachallenge.PurposeEnroll)
	f.factors.confirmErr = mfa.ErrInvalidCode
	_, err := f.complete.ConfirmEnrollment(context.Background(), f.ticket, c, token, "000000", false)
	if err != nil {
		response.Fail(f.writer, err)
	}
	if f.writer.Code != http.StatusBadRequest || !reflect.DeepEqual(*f.steps, []string{"reissue"}) {
		t.Fatalf("status=%d steps=%v body=%s", f.writer.Code, *f.steps, f.writer.Body.String())
	}
	if f.auth.decideCalls != 0 {
		t.Fatal("invalid confirmation code must not reach policy or delivery")
	}
	if !errors.Is(f.factors.confirmErr, mfa.ErrInvalidCode) {
		t.Fatal("fixture lost its cause")
	}
}

// TestMFANeedsEnrollmentKeepsOriginalEvidence 守护：没有可用因子时进入受限绑定，
// 但原事务已经验证的密码证据不能丢，否则首码确认后会签发无密码的单因子会话。
func TestMFANeedsEnrollmentKeepsOriginalEvidence(t *testing.T) {
	f := newCompletionFixture(t)
	c, _ := f.challenge(t, mfachallenge.PurposeLogin)
	f.factors.verifyErr = mfa.ErrNotEnrolled
	subject, decision, err := f.complete.Evidence(context.Background(), c, "123456")
	if err != nil || decision.State != authn.StateNeedsEnrollment {
		t.Fatalf("decision = %+v, err = %v", decision, err)
	}
	if subject.TenantID != "t_1" || subject.UserID != "u1" ||
		!reflect.DeepEqual(subject.Methods, []string{authn.MethodPassword}) {
		t.Fatalf("restricted enrollment lost original evidence: %+v", subject)
	}
}

func TestMFASessionReissueCannotDeliverIncompletePolicyDecision(t *testing.T) {
	f := newCompletionFixture(t)
	f.auth.decision = authn.Decision{State: authn.StateNeedsEnrollment}
	ctx := context.Background()
	base := authn.NewContext("t_1", "u1", 1, time.Now().UTC(), authn.MethodPassword)
	sess, err := f.sessions.Create(domain.WithCredentialVersion(
		authn.WithContext(ctx, base), 1), "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.complete.ReissueSession(ctx, sess, base, false, false)
	if err != nil {
		response.Fail(f.writer, err)
	}
	if f.writer.Code != http.StatusUnauthorized || len(f.writer.Result().Cookies()) != 0 || len(*f.steps) != 0 {
		t.Fatalf("incomplete reissue delivered credentials: %d %s steps=%v", f.writer.Code, f.writer.Body.String(), *f.steps)
	}
	if _, err := f.sessions.Get(ctx, "t_1", sess.ID); err != nil {
		t.Fatalf("failed reissue must leave the original session intact: %v", err)
	}
}

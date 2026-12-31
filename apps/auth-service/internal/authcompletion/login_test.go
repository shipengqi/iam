package authcompletion_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type loginStore struct {
	mfachallenge.Store
	inspected, consumed int
	markErr, reissueErr error
	afterPeek           func()
}

func (s *loginStore) Inspect(ctx context.Context, token string) (mfachallenge.Challenge, error) {
	s.inspected++
	ch, err := s.Store.Inspect(ctx, token)
	if s.afterPeek != nil {
		s.afterPeek()
	}
	return ch, err
}
func (s *loginStore) Consume(ctx context.Context, token string) (mfachallenge.Challenge, error) {
	s.consumed++
	return s.Store.Consume(ctx, token)
}
func (s *loginStore) MarkVerified(ctx context.Context, token string, ch mfachallenge.Challenge) error {
	if s.markErr != nil {
		return s.markErr
	}
	return s.Store.MarkVerified(ctx, token, ch)
}
func (s *loginStore) Reissue(ctx context.Context, ch mfachallenge.Challenge) (mfachallenge.Issued, error) {
	if s.reissueErr != nil {
		return mfachallenge.Issued{}, s.reissueErr
	}
	return s.Store.Reissue(ctx, ch)
}

type loginFixture struct {
	module     *authcompletion.Module
	authority  *authority
	challenges *loginStore
	sessions   *sso.MemoryStore
	audit      *fakeAuditPublisher
}

func newLoginFixture(t *testing.T) *loginFixture {
	t.Helper()
	a := &authority{user: &domain.User{ID: "u", TenantID: "t", Status: domain.AccountActive, CredentialVersion: 1, MFARequired: true}, factors: authn.Factors{Password: true, TOTP: true, WebAuthn: true}}
	store := &loginStore{Store: mfachallenge.NewMemoryStore()}
	sessions := sso.NewMemoryStore()
	issuer, err := sessionissue.New(tenantadmission.NewStubAdmission(), sessions)
	if err != nil {
		t.Fatal(err)
	}
	pub := &fakeAuditPublisher{}
	module := authcompletion.New(a, store).ForLogin(issuer, "https://auth.example.com", notify.NewAuditor(pub))
	return &loginFixture{module, a, store, sessions, pub}
}
func (f *loginFixture) issue(t *testing.T, purpose string) string {
	t.Helper()
	issued, err := f.challenges.IssueTransaction(context.Background(), mfachallenge.Challenge{
		TenantID: "t", UserID: "u", CredentialVersion: 1, Purpose: purpose, Methods: []string{authn.MethodPassword}, AuthTime: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return issued.Token
}
func totpFactor(_ context.Context, ch mfachallenge.Challenge) (authcompletion.FactorResult, error) {
	return authcompletion.FactorResult{Context: ch.AuthContext().Verified(authn.MethodTOTP, time.Now().UTC(), false)}, nil
}
func (f *loginFixture) assertNoDelivery(t *testing.T) {
	t.Helper()
	sessions, err := f.sessions.ListByUser(context.Background(), "t", "u")
	if err != nil || len(sessions) != 0 || len(f.audit.events) != 0 {
		t.Fatalf("unexpected delivery/audit: sessions=%v events=%v err=%v", sessions, f.audit.events, err)
	}
}

func TestPendingBindingRejectionPreservesToken(t *testing.T) {
	for _, tc := range []struct{ name, tenant, purpose string }{{"cross tenant", "foreign", mfachallenge.PurposeLogin}, {"wrong purpose", "t", mfachallenge.PurposeEnroll}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLoginFixture(t)
			token := f.issue(t, mfachallenge.PurposeLogin)
			called := false
			_, err := f.module.CompletePending(context.Background(), tc.tenant, token, tc.purpose, false, func(ctx context.Context, ch mfachallenge.Challenge) (authcompletion.FactorResult, error) {
				called = true
				return totpFactor(ctx, ch)
			})
			if err == nil || called || f.challenges.consumed != 0 {
				t.Fatalf("rejection err=%v called=%v consumes=%d", err, called, f.challenges.consumed)
			}
			if _, err := f.challenges.Store.Inspect(context.Background(), token); err != nil {
				t.Fatal("rightful owner lost token", err)
			}
			if _, err := f.module.CompletePending(context.Background(), "t", token, mfachallenge.PurposeLogin, false, totpFactor); err != nil {
				t.Fatal("rightful owner cannot complete", err)
			}
		})
	}
}

func TestPendingAdmissionRunsBeforeChallengeAccess(t *testing.T) {
	f := newLoginFixture(t)
	deny := response.NewAPIError(response.CodeForbidden, "tenant denied", nil)
	admission := tenantadmission.NewStubAdmission()
	admission.SetErr(deny)
	issuer, err := sessionissue.New(admission, f.sessions)
	if err != nil {
		t.Fatal(err)
	}
	module := authcompletion.New(f.authority, f.challenges).ForLogin(issuer, "", nil)
	token := f.issue(t, mfachallenge.PurposeEnroll)
	_, err = module.CompletePending(context.Background(), "t", token, mfachallenge.PurposeEnroll, false, totpFactor)
	if err != deny || f.challenges.inspected != 0 || f.challenges.consumed != 0 {
		t.Fatalf("admission error=%v reads=%d consumes=%d", err, f.challenges.inspected, f.challenges.consumed)
	}
	if _, err := module.InspectPending(context.Background(), "t", token, mfachallenge.PurposeEnroll); err != deny {
		t.Fatal(err)
	}
}

func TestPendingRechecksBindingAfterConsume(t *testing.T) {
	f := newLoginFixture(t)
	token := f.issue(t, mfachallenge.PurposeLogin)
	f.challenges.afterPeek = func() {
		ch, _ := f.challenges.Store.Inspect(context.Background(), token)
		ch.TenantID = "foreign"
		if err := f.challenges.Store.MarkVerified(context.Background(), token, ch); err != nil {
			t.Fatal(err)
		}
	}
	_, err := f.module.CompletePending(context.Background(), "t", token, mfachallenge.PurposeLogin, false, func(context.Context, mfachallenge.Challenge) (authcompletion.FactorResult, error) {
		t.Fatal("mismatched consumed subject reached factor")
		return authcompletion.FactorResult{}, nil
	})
	if err == nil {
		t.Fatal("changed binding accepted")
	}
	f.assertNoDelivery(t)
}

func TestPendingRetryCopiesErrorAndPreservesEvidence(t *testing.T) {
	f := newLoginFixture(t)
	token := f.issue(t, mfachallenge.PurposeEnroll)
	original := response.NewAPIError(response.CodeValidation, "invalid code", map[string]any{"reason": "factor_rejected"})
	fail := func(context.Context, mfachallenge.Challenge) (authcompletion.FactorResult, error) {
		return authcompletion.FactorResult{}, fmt.Errorf("wrapped: %w", original)
	}
	_, err := f.module.CompletePending(context.Background(), "t", token, mfachallenge.PurposeEnroll, false, fail)
	api := assertCode(t, err, response.CodeValidation)
	details := api.Details.(map[string]any)
	if api == original || !reflect.DeepEqual(original.Details, map[string]any{"reason": "factor_rejected"}) || details["reason"] != "factor_rejected" {
		t.Fatal("shared error or diagnostics changed")
	}
	next := details["mfa_token"].(string)
	ch, err := f.challenges.Store.Inspect(context.Background(), next)
	if err != nil || ch.Attempts != 1 || ch.Purpose != mfachallenge.PurposeEnroll || !reflect.DeepEqual(ch.Methods, []string{authn.MethodPassword}) {
		t.Fatalf("retry lost evidence: %+v %v", ch, err)
	}
	if _, err := f.challenges.Store.Inspect(context.Background(), token); !errors.Is(err, mfachallenge.ErrInvalidChallenge) {
		t.Fatal("old token replayable", err)
	}
	for attempts := 1; attempts < mfachallenge.MaxAttempts; attempts++ {
		_, err = f.module.CompletePending(context.Background(), "t", next, mfachallenge.PurposeEnroll, false, fail)
		if attempts == mfachallenge.MaxAttempts-1 {
			assertCode(t, err, response.CodeInvalidMFAChallenge)
			break
		}
		next = assertCode(t, err, response.CodeValidation).Details.(map[string]any)["mfa_token"].(string)
	}
	f.assertNoDelivery(t)
}

func TestPendingTerminalAndReissueFailures(t *testing.T) {
	for _, terminal := range []bool{false, true} {
		f := newLoginFixture(t)
		token := f.issue(t, mfachallenge.PurposeLogin)
		cause := response.NewAPIError(response.CodeForbidden, "account unavailable", nil)
		f.challenges.reissueErr = response.NewAPIError(response.CodeStateUnavailable, "store down", nil)
		_, err := f.module.CompletePending(context.Background(), "t", token, mfachallenge.PurposeLogin, false, func(context.Context, mfachallenge.Challenge) (authcompletion.FactorResult, error) {
			if terminal {
				return authcompletion.FactorResult{}, authcompletion.Terminal(cause)
			}
			return authcompletion.FactorResult{}, cause
		})
		if terminal {
			if err != cause {
				t.Fatal("terminal cause lost", err)
			}
		} else {
			assertCode(t, err, response.CodeStateUnavailable)
		}
		f.assertNoDelivery(t)
	}
}

func TestPendingVerifiedRecoveryAndGeneration(t *testing.T) {
	for _, enroll := range []bool{false, true} {
		t.Run(fmt.Sprint("enroll=", enroll), func(t *testing.T) {
			f := newLoginFixture(t)
			purpose := mfachallenge.PurposeLogin
			if enroll {
				purpose = mfachallenge.PurposeEnroll
			}
			token := f.issue(t, purpose)
			calls := 0
			factor := func(ctx context.Context, ch mfachallenge.Challenge) (authcompletion.FactorResult, error) {
				calls++
				result, err := totpFactor(ctx, ch)
				if enroll {
					f.authority.user.CredentialVersion = 2
					result.Enrollment = true
				}
				return result, err
			}
			f.audit.err = errors.New("outbox down")
			_, err := f.module.CompletePending(context.Background(), "t", token, purpose, false, factor)
			assertCode(t, err, response.CodeStateUnavailable)
			ch, err := f.challenges.Store.Inspect(context.Background(), token)
			version := int64(1)
			if enroll {
				version = 2
			}
			if err != nil || !ch.Verified || ch.CredentialVersion != version {
				t.Fatalf("verified fact unavailable: %+v %v", ch, err)
			}
			f.assertNoDelivery(t)
			f.audit.err = nil
			delivery, err := f.module.CompletePending(context.Background(), "t", token, purpose, false, factor)
			if err != nil || calls != 1 || delivery.Done.Session == nil || delivery.Done.Session.Session.CredentialVersion != version {
				t.Fatalf("recovery=%+v err=%v verifies=%d", delivery, err, calls)
			}
			if len(f.audit.events) != 1 {
				t.Fatal("missing success audit")
			}
			if _, err := f.module.CompletePending(context.Background(), "t", token, purpose, false, factor); err == nil {
				t.Fatal("delivered token replayable")
			}
		})
	}
}

func TestPendingCannotReviveStaleGeneration(t *testing.T) {
	for _, stage := range []string{"before verification", "during verification", "verified enrollment retry"} {
		t.Run(stage, func(t *testing.T) {
			f := newLoginFixture(t)
			token := f.issue(t, mfachallenge.PurposeEnroll)
			calls := 0
			if stage == "before verification" {
				f.authority.user.CredentialVersion = 2
			}
			if stage == "verified enrollment retry" {
				ch, _ := f.challenges.Store.Inspect(context.Background(), token)
				ch.Methods = append(ch.Methods, authn.MethodTOTP)
				_ = f.challenges.Store.MarkVerified(context.Background(), token, ch)
				f.authority.user.CredentialVersion = 2
			}
			_, err := f.module.CompletePending(context.Background(), "t", token, mfachallenge.PurposeEnroll, false, func(ctx context.Context, ch mfachallenge.Challenge) (authcompletion.FactorResult, error) {
				calls++
				f.authority.user.CredentialVersion = 2
				return totpFactor(ctx, ch)
			})
			assertCode(t, err, response.CodeUnauthorized)
			if stage != "during verification" && calls != 0 {
				t.Fatal("stale evidence consumed factor")
			}
			f.assertNoDelivery(t)
		})
	}
}

func TestPendingUnavailableFactorAndRecoveryRemainRestricted(t *testing.T) {
	for _, recovery := range []bool{false, true} {
		f := newLoginFixture(t)
		token := f.issue(t, mfachallenge.PurposeLogin)
		_, err := f.module.CompletePending(context.Background(), "t", token, mfachallenge.PurposeLogin, false, func(_ context.Context, ch mfachallenge.Challenge) (authcompletion.FactorResult, error) {
			if recovery {
				return authcompletion.FactorResult{Context: ch.AuthContext().Verified(authn.MethodRecoveryCode, time.Now().UTC(), false)}, nil
			}
			return authcompletion.FactorResult{Unavailable: true}, nil
		})
		code := response.CodeMFAEnrollmentRequired
		if recovery {
			code = response.CodeMFARecoveryRequired
		}
		next := assertCode(t, err, code).Details.(map[string]any)["mfa_token"].(string)
		ch, err := f.challenges.Store.Inspect(context.Background(), next)
		if err != nil || ch.Purpose != mfachallenge.PurposeEnroll || !ch.AuthContext().Has(authn.MethodPassword) {
			t.Fatalf("restriction lost evidence: %+v %v", ch, err)
		}
		f.assertNoDelivery(t)
	}
}

func TestPendingMarkFailureStopsAuditAndDelivery(t *testing.T) {
	f := newLoginFixture(t)
	token := f.issue(t, mfachallenge.PurposeLogin)
	f.challenges.markErr = response.NewAPIError(response.CodeStateUnavailable, "store down", nil)
	_, err := f.module.CompletePending(context.Background(), "t", token, mfachallenge.PurposeLogin, false, totpFactor)
	assertCode(t, err, response.CodeStateUnavailable)
	f.assertNoDelivery(t)
}

func TestFreshDeliveryUsesOriginalAuthorizationBinding(t *testing.T) {
	f := newLoginFixture(t)
	admission := tenantadmission.NewStubAdmission()
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.SSOEnabled = false
	admission.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 0))
	issuer, err := sessionissue.NewWithTransactions(admission, f.sessions, authtxn.New(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts)))
	if err != nil {
		t.Fatal(err)
	}
	module := f.module.ForLogin(issuer, "https://auth.example.com", nil)
	binding := &authtxn.Binding{ClientID: "rp", RedirectURI: "https://rp.example/callback", CodeChallenge: "challenge", CodeChallengeMethod: "S256", Scope: "openid"}
	subject := authn.NewContext("t", "u", 1, time.Now().UTC(), authn.MethodPassword).Verified(authn.MethodTOTP, time.Now().UTC(), false)
	_, delivery, err := module.CompleteFresh(context.Background(), subject, binding, true)
	if err != nil || delivery.Done.Session != nil || delivery.AuthorizeURL == "" || len(f.audit.events) != 1 {
		t.Fatalf("fresh delivery=%+v err=%v", delivery, err)
	}
}

type failingSessions struct {
	sso.Store
	err error
}

func (s *failingSessions) Create(ctx context.Context, tenantID, userID string, ttl time.Duration) (*sso.Session, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.Store.Create(ctx, tenantID, userID, ttl)
}

func TestPendingDeliveryFailurePreservesVerifiedResult(t *testing.T) {
	f := newLoginFixture(t)
	store := &failingSessions{Store: f.sessions, err: errors.New("session store down")}
	issuer, err := sessionissue.New(tenantadmission.NewStubAdmission(), store)
	if err != nil {
		t.Fatal(err)
	}
	module := f.module.ForLogin(issuer, "https://auth.example.com", nil)
	token := f.issue(t, mfachallenge.PurposeLogin)
	calls := 0
	factor := func(ctx context.Context, ch mfachallenge.Challenge) (authcompletion.FactorResult, error) {
		calls++
		return totpFactor(ctx, ch)
	}
	_, err = module.CompletePending(context.Background(), "t", token, mfachallenge.PurposeLogin, false, factor)
	assertCode(t, err, response.CodeStateUnavailable)
	ch, err := f.challenges.Store.Inspect(context.Background(), token)
	if err != nil || !ch.Verified || len(f.audit.events) != 1 {
		t.Fatalf("verified=%v audit=%v err=%v", ch.Verified, f.audit.events, err)
	}
	store.err = nil
	delivery, err := module.CompletePending(context.Background(), "t", token, mfachallenge.PurposeLogin, false, factor)
	if err != nil || calls != 1 || delivery.Done.Session == nil {
		t.Fatalf("delivery=%+v verifies=%d err=%v", delivery, calls, err)
	}
}

func TestPendingCurrentPolicyStopsBeforeMarkAuditOrDelivery(t *testing.T) {
	f := newLoginFixture(t)
	token := f.issue(t, mfachallenge.PurposeLogin)
	f.authority.allowed = []string{authn.FactorWebAuthn}
	_, err := f.module.CompletePending(context.Background(), "t", token, mfachallenge.PurposeLogin, false, totpFactor)
	assertCode(t, err, response.CodeNeedsMFA)
	f.assertNoDelivery(t)
	if _, err := f.challenges.Store.Inspect(context.Background(), token); !errors.Is(err, mfachallenge.ErrInvalidChallenge) {
		t.Fatal("incomplete factor result marked verified", err)
	}
}

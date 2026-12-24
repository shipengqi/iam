package authcompletion

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type recordingChallengeStore struct {
	challenge mfachallenge.Challenge
	calls     int
	err       error
	expiresIn int
}

func (s *recordingChallengeStore) Issue(context.Context, string, string) (string, error) {
	return "ignored", nil
}
func (s *recordingChallengeStore) IssueTransaction(_ context.Context, c mfachallenge.Challenge) (mfachallenge.Issued, error) {
	s.calls++
	s.challenge = c
	if s.err != nil {
		return mfachallenge.Issued{}, s.err
	}
	expires := s.expiresIn
	if expires <= 0 {
		expires = mfachallenge.ExpiresInSeconds
	}
	return mfachallenge.Issued{Token: "pending-token", ExpiresIn: expires}, nil
}
func (s *recordingChallengeStore) Reissue(context.Context, mfachallenge.Challenge) (mfachallenge.Issued, error) {
	return mfachallenge.Issued{}, errors.New("not used")
}
func (s *recordingChallengeStore) Consume(context.Context, string) (mfachallenge.Challenge, error) {
	return mfachallenge.Challenge{}, mfachallenge.ErrInvalidChallenge
}
func (s *recordingChallengeStore) Inspect(context.Context, string) (mfachallenge.Challenge, error) {
	return mfachallenge.Challenge{}, mfachallenge.ErrInvalidChallenge
}
func (s *recordingChallengeStore) MarkVerified(context.Context, string, mfachallenge.Challenge) error {
	return nil
}
func (s *recordingChallengeStore) Clear(context.Context, string) error { return nil }

func TestBeginPendingMapsFourAuthnStates(t *testing.T) {
	at := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	binding := &authtxn.Binding{ClientID: "app1"}
	subject := authn.Context{
		TenantID: "t1", UserID: "u1", CredentialVersion: 7, AuthTime: at,
		Methods: []string{authn.MethodPassword}, UserVerified: true,
	}
	cases := []struct {
		name        string
		decision    authn.Decision
		wantCode    string
		wantStatus  int
		wantPurpose string
		wantFactors []string
		wantIssue   int
	}{
		{
			name: "needs factor", decision: authn.Decision{State: authn.StateNeedsFactor,
				Available: []string{authn.FactorWebAuthn}},
			wantCode: response.CodeNeedsMFA, wantStatus: http.StatusUnauthorized,
			wantPurpose: mfachallenge.PurposeLogin, wantFactors: []string{authn.FactorWebAuthn}, wantIssue: 1,
		},
		{
			name: "needs enrollment", decision: authn.Decision{State: authn.StateNeedsEnrollment},
			wantCode: response.CodeMFAEnrollmentRequired, wantStatus: http.StatusUnauthorized,
			wantPurpose: mfachallenge.PurposeEnroll,
			wantFactors: []string{authn.FactorTOTP, authn.FactorWebAuthn}, wantIssue: 1,
		},
		{
			name: "needs recovery", decision: authn.Decision{State: authn.StateNeedsRecovery},
			wantCode: response.CodeMFARecoveryRequired, wantStatus: http.StatusUnauthorized,
			wantPurpose: mfachallenge.PurposeEnroll,
			wantFactors: []string{authn.FactorTOTP, authn.FactorWebAuthn}, wantIssue: 1,
		},
		{
			name: "completed is rejected", decision: authn.Decision{State: authn.StateCompleted},
			wantCode: response.CodeInternal, wantStatus: http.StatusInternalServerError, wantIssue: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &recordingChallengeStore{}
			err := beginPending(context.Background(), store, subject, binding, tc.decision)
			apiErr, ok := err.(*response.APIError)
			if !ok {
				t.Fatalf("error type = %T, want *APIError (%v)", err, err)
			}
			if apiErr.Code != tc.wantCode || apiErr.HTTPStatus != tc.wantStatus {
				t.Fatalf("error = %s/%d, want %s/%d", apiErr.Code, apiErr.HTTPStatus, tc.wantCode, tc.wantStatus)
			}
			if store.calls != tc.wantIssue {
				t.Fatalf("issue calls = %d, want %d", store.calls, tc.wantIssue)
			}
			if tc.wantIssue == 0 {
				return
			}
			details, ok := apiErr.Details.(map[string]any)
			if !ok {
				t.Fatalf("details = %T", apiErr.Details)
			}
			if details["mfa_token"] != "pending-token" || details["expires_in"] != mfachallenge.ExpiresInSeconds {
				t.Fatalf("envelope = %v", details)
			}
			if details["purpose"] != tc.wantPurpose {
				t.Fatalf("purpose = %v, want %s", details["purpose"], tc.wantPurpose)
			}
			factors, ok := details["available_factors"].([]string)
			if !ok || !slicesEqual(factors, tc.wantFactors) {
				t.Fatalf("factors = %v, want %v", details["available_factors"], tc.wantFactors)
			}
			c := store.challenge
			if c.TenantID != "t1" || c.UserID != "u1" || c.CredentialVersion != 7 ||
				c.Purpose != tc.wantPurpose || !c.UserVerified || c.Binding != binding ||
				!c.AuthTime.Equal(at) || len(c.Methods) != 1 || c.Methods[0] != authn.MethodPassword {
				t.Fatalf("challenge = %+v", c)
			}
		})
	}
}

func TestBeginPendingPropagatesStoreFailure(t *testing.T) {
	store := &recordingChallengeStore{err: errors.New("store down")}
	err := beginPending(context.Background(), store, authn.NewContext("t1", "u1", 7, time.Now(), authn.MethodPassword),
		nil, authn.Decision{State: authn.StateNeedsFactor})
	if err == nil || err.Error() != "store down" {
		t.Fatalf("store error = %v, want propagated", err)
	}
}

func TestBeginPendingUsesIssuedExpiresIn(t *testing.T) {
	store := &recordingChallengeStore{expiresIn: 120}
	err := beginPending(context.Background(), store, authn.NewContext("t1", "u1", 7, time.Now(), authn.MethodPassword),
		nil, authn.Decision{State: authn.StateNeedsFactor})
	apiErr, ok := err.(*response.APIError)
	if !ok {
		t.Fatalf("error type = %T", err)
	}
	details, ok := apiErr.Details.(map[string]any)
	if !ok {
		t.Fatalf("details = %T", apiErr.Details)
	}
	if details["expires_in"] != 120 {
		t.Fatalf("expires_in = %v, want 120", details["expires_in"])
	}
}

func TestBeginPendingFiltersBindableFactorsByPolicy(t *testing.T) {
	store := &recordingChallengeStore{expiresIn: 300}
	err := beginPending(context.Background(), store,
		authn.NewContext("t1", "u1", 7, time.Now(), authn.MethodPassword),
		nil, authn.Decision{State: authn.StateNeedsEnrollment}, authn.FactorWebAuthn)
	apiErr, ok := err.(*response.APIError)
	if !ok {
		t.Fatalf("error type = %T", err)
	}
	details := apiErr.Details.(map[string]any)
	factors, _ := details["available_factors"].([]string)
	if !slicesEqual(factors, []string{authn.FactorWebAuthn}) {
		t.Fatalf("bindable available_factors = %v, want [webauthn]", factors)
	}
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

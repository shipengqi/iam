package authcompletion_test

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type authority struct {
	user               *domain.User
	factors            authn.Factors
	required           bool
	allowed            []string
	readErr, policyErr error
	policyCalls        int
}

func (a *authority) UserByID(context.Context, string) (*domain.User, error) { return a.user, a.readErr }
func (a *authority) Decide(_ context.Context, c authn.Context, required bool) (authn.Decision, error) {
	a.policyCalls++
	if a.policyErr != nil {
		return authn.Decision{}, a.policyErr
	}
	return authn.Evaluate(c, authn.Requirement{RequireMFA: required || a.required, AllowedFactors: a.allowed}, a.factors), nil
}
func assertCode(t *testing.T, err error, code string) *response.APIError {
	t.Helper()
	var api *response.APIError
	if !errors.As(err, &api) || api.Code != code {
		t.Fatalf("want %s, got %v", code, err)
	}
	return api
}

func TestEveryEvidenceUsesCurrentAccountAndPolicy(t *testing.T) {
	ctx := domain.WithTenant(context.Background(), "t")
	now := time.Now().UTC()
	for _, method := range []string{authn.MethodPassword, authn.MethodWebAuthn, authn.MethodFederated} {
		t.Run(method, func(t *testing.T) {
			a := &authority{user: &domain.User{ID: "u", TenantID: "t", Status: domain.AccountActive, CredentialVersion: 1}, factors: authn.Factors{Password: true, TOTP: true, WebAuthn: true}}
			m := authcompletion.New(a, mfachallenge.NewMemoryStore())
			original := authn.NewContext("t", "u", 1, now, method)
			result, err := m.Finish(ctx, original, nil)
			if err != nil || !reflect.DeepEqual(result.Context, original) {
				t.Fatalf("ordinary completion: %+v %v", result, err)
			}
			a.user.CredentialVersion = 2
			_, err = m.Finish(ctx, original, nil)
			assertCode(t, err, response.CodeUnauthorized)
			if a.policyCalls != 1 {
				t.Fatal("stale evidence reached policy")
			}
			a.user.CredentialVersion = 1
			a.user.Status = domain.AccountSuspended
			_, err = m.Finish(ctx, original, nil)
			assertCode(t, err, response.CodeUnauthorized)
			a.user.Status = domain.AccountActive
			a.user.TenantID = "foreign"
			_, err = m.Finish(ctx, original, nil)
			assertCode(t, err, response.CodeUnauthorized)
			a.user.TenantID = "t"
			a.readErr = response.NewAPIError(response.CodeStateUnavailable, "state down", nil)
			_, err = m.Finish(ctx, original, nil)
			if err != a.readErr {
				t.Fatal("account error was lost")
			}
			a.readErr = nil
			a.policyErr = response.NewAPIError(response.CodeStateUnavailable, "policy down", nil)
			_, err = m.Finish(ctx, original, nil)
			if err != a.policyErr {
				t.Fatal("policy error was lost")
			}
		})
	}
}

func TestPendingPreservesEvidenceAndAuthorizationBinding(t *testing.T) {
	ctx := domain.WithTenant(context.Background(), "t")
	a := &authority{user: &domain.User{ID: "u", TenantID: "t", Status: domain.AccountActive, CredentialVersion: 7}, required: true, factors: authn.Factors{Password: true, TOTP: true}}
	challenges := mfachallenge.NewMemoryStore()
	m := authcompletion.New(a, challenges)
	original := authn.NewContext("t", "u", 7, time.Now().UTC(), authn.MethodPassword)
	binding := &authtxn.Binding{ClientID: "app", RedirectURI: "https://app.test/cb", State: "state", CodeChallenge: "challenge"}
	_, err := m.Finish(ctx, original, binding)
	api := assertCode(t, err, response.CodeNeedsMFA)
	token := api.Details.(map[string]any)["mfa_token"].(string)
	pending, err := challenges.Inspect(ctx, token)
	if err != nil || !reflect.DeepEqual(pending.AuthContext(), original) || !reflect.DeepEqual(pending.Binding, binding) {
		t.Fatalf("pending lost facts: %+v %v", pending, err)
	}
	// Policy can strengthen during an existing authentication, and only actual
	// new evidence can complete it. Current factor registration alone is not MFA.
	completed := original.Verified(authn.MethodTOTP, time.Now().UTC(), false)
	if _, err := m.Finish(ctx, completed, binding); err != nil {
		t.Fatal(err)
	}
	a.allowed = []string{authn.FactorWebAuthn}
	_, err = m.Finish(ctx, completed, binding)
	assertCode(t, err, response.CodeMFAEnrollmentRequired)
}

func TestConfirmationIsTheOnlyGenerationTransition(t *testing.T) {
	ctx := domain.WithTenant(context.Background(), "t")
	a := &authority{user: &domain.User{ID: "u", TenantID: "t", Status: domain.AccountActive, CredentialVersion: 1}, required: true, factors: authn.Factors{Password: true, TOTP: true}}
	m := authcompletion.New(a, mfachallenge.NewMemoryStore())
	original := authn.NewContext("t", "u", 1, time.Now().UTC(), authn.MethodPassword)
	if err := m.AuthorizeOriginal(ctx, original); err != nil {
		t.Fatal(err)
	}
	a.user.CredentialVersion = 2
	verified := original.Verified(authn.MethodTOTP, time.Now().UTC(), false)
	_, err := m.Finish(ctx, verified, nil)
	assertCode(t, err, response.CodeUnauthorized)
	result, err := m.AfterConfirmation(ctx, verified, nil)
	if err != nil || result.Context.CredentialVersion != 2 || !result.Context.AuthTime.Equal(original.AuthTime) {
		t.Fatalf("confirmation: %+v %v", result, err)
	}
	a.user.Status = domain.AccountSuspended
	_, err = m.AfterConfirmation(ctx, verified, nil)
	assertCode(t, err, response.CodeUnauthorized)
}

func TestFederatedAndUPDoNotEnterAnUnfinishableOTPTransaction(t *testing.T) {
	ctx := domain.WithTenant(context.Background(), "t")
	for _, method := range []string{authn.MethodFederated, authn.MethodWebAuthn} {
		a := &authority{user: &domain.User{ID: "u", TenantID: "t", Status: domain.AccountActive, CredentialVersion: 1}, required: true, factors: authn.Factors{Password: true, TOTP: true, WebAuthn: true}}
		m := authcompletion.New(a, mfachallenge.NewMemoryStore())
		original := authn.NewContext("t", "u", 1, time.Now().UTC(), method)
		_, err := m.Finish(ctx, original, nil)
		api := assertCode(t, err, response.CodeUnauthorized)
		details := api.Details.(map[string]any)
		if details["mfa_token"] != nil || details["reauthentication_required"] != true || !reflect.DeepEqual(details["available_factors"], []string{authn.FactorPassword, authn.FactorWebAuthn}) {
			t.Fatal(details)
		}
		_, err = m.Finish(ctx, original.Verified(authn.MethodTOTP, time.Now().UTC(), false), nil)
		assertCode(t, err, response.CodeUnauthorized)
		a.factors = authn.Factors{TOTP: true}
		_, err = m.Finish(ctx, original, nil)
		assertCode(t, err, response.CodeForbidden)
	}
	a := &authority{user: &domain.User{ID: "u", TenantID: "t", Status: domain.AccountActive, CredentialVersion: 1}, required: true, factors: authn.Factors{WebAuthn: true}}
	m := authcompletion.New(a, mfachallenge.NewMemoryStore())
	uv := authn.NewContext("t", "u", 1, time.Now().UTC(), authn.MethodWebAuthn)
	uv.UserVerified = true
	if _, err := m.Finish(ctx, uv, nil); err != nil {
		t.Fatal(err)
	}
	a.allowed = []string{authn.FactorTOTP}
	_, err := m.Finish(ctx, uv, nil)
	assertCode(t, err, response.CodeForbidden)
}

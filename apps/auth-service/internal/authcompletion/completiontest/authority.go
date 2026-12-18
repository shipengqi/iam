// Package completiontest supplies a policy-reading authority for protocol tests
// whose subject lookup is an in-memory resolver or a migrated SQL reader.
package completiontest

import (
	"context"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
)

type Authority struct {
	Read             func(context.Context, string) (*domain.User, error)
	Admission        tenantadmission.TenantAdmission
	Factors          authn.Factors
	RecordLogin      func(context.Context, string, time.Time) error
	AllowedFactorsFn func(context.Context, string, string) ([]string, error)
}

func (a Authority) UserByID(ctx context.Context, id string) (*domain.User, error) {
	return a.Read(ctx, id)
}
func (a Authority) AllowedFactors(ctx context.Context, tenantID, userID string) ([]string, error) {
	if a.AllowedFactorsFn != nil {
		return a.AllowedFactorsFn(ctx, tenantID, userID)
	}
	admitted, err := a.Admission.Admit(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return append([]string(nil), admitted.Config().Auth.AllowedMFAMethods...), nil
}
func (a Authority) RecordLoginOnComplete(ctx context.Context, id string, at time.Time) error {
	if a.RecordLogin != nil {
		return a.RecordLogin(ctx, id, at)
	}
	return nil
}
func (a Authority) Decide(ctx context.Context, subject authn.Context, required bool) (authn.Decision, error) {
	admitted, err := a.Admission.Admit(ctx, subject.TenantID)
	if err != nil {
		return authn.Decision{}, err
	}
	cfg := admitted.Config()
	return authn.Evaluate(subject, authn.Requirement{RequireMFA: required || cfg.Auth.RequireMFA, AllowedFactors: cfg.Auth.AllowedMFAMethods}, a.Factors), nil
}
func New(read func(context.Context, string) (*domain.User, error), admission tenantadmission.TenantAdmission) *authcompletion.Module {
	return authcompletion.New(Authority{Read: read, Admission: admission, Factors: authn.Factors{Password: true, TOTP: true}}, mfachallenge.NewMemoryStore())
}
func ForUser(user *domain.User, admission tenantadmission.TenantAdmission) *authcompletion.Module {
	return New(func(ctx context.Context, _ string) (*domain.User, error) {
		copy := *user
		if copy.TenantID == "" {
			copy.TenantID, _ = domain.TenantIDFromContext(ctx)
		}
		return &copy, nil
	}, admission)
}

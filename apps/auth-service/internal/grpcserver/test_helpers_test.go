package grpcserver_test

import (
	"context"
	"errors"

	"github.com/iam-platform/iam/apps/auth-service/internal/authz"
	"github.com/iam-platform/iam/apps/auth-service/internal/grpcserver"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/platformauth"
	"github.com/iam-platform/iam/packages/go/rbac"
)

var errTestStub = errors.New("grpcserver test: stub not configured")

// These adapters fill the seams a focused protocol test does not exercise.
// They are explicit fail-closed implementations, not missing dependencies.
type testPlatform struct{}

func (testPlatform) Authorize(context.Context, string, string, string, string) (platformauth.Authority, error) {
	return platformauth.Authority{}, nil
}

type testPolicy struct{}

func (testPolicy) Evaluate(context.Context, string, string, string, string, string, map[string]any) (rbac.Decision, error) {
	return rbac.Decision{}, nil
}
func (testPolicy) Check(context.Context, string, string, string, string, string, map[string]any) (bool, error) {
	return false, nil
}
func (testPolicy) RolesFor(context.Context, string, string) ([]string, error) { return nil, nil }
func (testPolicy) Invalidate(string)                                          {}

type testLockouts struct{}

func (testLockouts) CheckMany(context.Context, []string) (map[string]lockout.Status, error) {
	return map[string]lockout.Status{}, nil
}
func (testLockouts) Clear(context.Context, string) error { return nil }

type testLockoutUsers struct{}

func (testLockoutUsers) GetByIDs(context.Context, []string) (map[string]*domain.User, error) {
	return nil, errTestStub
}

type testVerificationSender struct{}

func (testVerificationSender) SendVerification(context.Context, string, string) error { return nil }

// newTestServer is the single construction seam for grpcserver tests. Every
// required dependency has a concrete adapter here; production crosses the
// same constructor with real adapters.
func newTestServer(overrides grpcserver.ServerDeps) *grpcserver.Server {
	deps := grpcserver.ServerDeps{
		Admission: tenantadmission.NewStubAdmission(), Sessions: sso.NewMemoryStore(),
		Revocation: platformcred.New(platformcred.NewMemorySink(), platformcred.NewMemoryReporter(), 0),
		Policies:   testPolicy{},
		Lockouts:   testLockouts{}, LockoutUsers: testLockoutUsers{},
		Recovery: testVerificationSender{},
	}
	if overrides.Verifier != nil {
		deps.Verifier = overrides.Verifier
	}
	if overrides.Sessions != nil {
		deps.Sessions = overrides.Sessions
	}
	if overrides.States != nil {
		deps.States = overrides.States
	}
	if overrides.Admission != nil {
		deps.Admission = overrides.Admission
	}
	if overrides.Revocation != nil {
		deps.Revocation = overrides.Revocation
	}
	if overrides.Policies != nil {
		deps.Policies = overrides.Policies
	}

	if overrides.Lockouts != nil {
		deps.Lockouts = overrides.Lockouts
	}
	if overrides.LockoutUsers != nil {
		deps.LockoutUsers = overrides.LockoutUsers
	}
	if overrides.Recovery != nil {
		deps.Recovery = overrides.Recovery
	}
	if overrides.Authorization != nil {
		deps.Authorization = overrides.Authorization
	} else {
		deps.Authorization = authz.New(authz.Deps{Verifier: testAccessVerifier{deps.Verifier},
			States: deps.States, Admission: deps.Admission, Policies: deps.Policies, Platform: testPlatform{}})
	}
	return grpcserver.NewServer(deps)
}

// Test verifier adapters preserve the signature of pre-existing RPC fixtures.
type testAccessVerifier struct{ verifier grpcserver.TokenVerifier }

func (v testAccessVerifier) VerifyAccessTokenAnyAudience(ctx context.Context, token string) (oidc.TokenClaims, error) {
	if v.verifier == nil {
		return oidc.TokenClaims{}, oidc.ErrTokenRevoked
	}
	return v.verifier.VerifyToken(ctx, token)
}

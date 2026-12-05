// Package testsupport holds the in-memory adapters used by auth-service
// tests. Tests assemble the same complete dependency values as production;
// no module is constructed with a nil adapter and no request relies on a
// fallback that production cannot take.
package testsupport

import (
	"context"
	"errors"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/orgmfapolicy"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
)

// ErrNoUser is returned by the empty reader used for transport-only tests.
var ErrNoUser = errors.New("testsupport: user store is empty")

type emptyUserStore struct{}

func (emptyUserStore) GetByPhone(context.Context, string) (*domain.User, error) {
	return nil, ErrNoUser
}
func (emptyUserStore) GetByEmail(context.Context, string) (*domain.User, error) {
	return nil, ErrNoUser
}
func (emptyUserStore) GetByUsername(context.Context, string) (*domain.User, error) {
	return nil, ErrNoUser
}
func (emptyUserStore) GetByID(context.Context, string) (*domain.User, error) { return nil, ErrNoUser }
func (emptyUserStore) ExistsByPhone(context.Context, string) (bool, error)   { return false, nil }
func (emptyUserStore) ExistsByEmail(context.Context, string) (bool, error)   { return false, nil }
func (emptyUserStore) Create(context.Context, *domain.User) error            { return ErrNoUser }

// PasswordTOTPFactors is the baseline factor adapter for tests that do not
// exercise authenticator binding. Tests with a specific factor set assemble
// usecase.New(Deps) with their own adapter.
type PasswordTOTPFactors struct{}

func (PasswordTOTPFactors) Factors(context.Context, string, string) (authn.Factors, error) {
	return authn.Factors{Password: true, TOTP: true}, nil
}

// BaselineOrgPolicy is the non-strengthening organization policy adapter.
type BaselineOrgPolicy struct{}

func (BaselineOrgPolicy) ForUser(context.Context, string, string) (orgmfapolicy.Policy, error) {
	return orgmfapolicy.Default(), nil
}

// AuthUsecase builds one complete dependency value around the adapters tests
// already use for readers, captcha storage, lockout and admission.
func AuthUsecase(reader usecase.UserReader, writer usecase.UserWriter, caps captcha.Store,
	locks *lockout.Service, admission tenantadmission.TenantAdmission) *usecase.AuthUsecase {
	return usecase.New(usecase.Deps{
		Reader: reader, Writer: writer, Captchas: captcha.NewGate(caps), Lockout: locks,
		Admission:  tenantadmission.MustAdmission(admission),
		Challenges: mfachallenge.NewMemoryStore(), Factors: PasswordTOTPFactors{},
		OrgPolicies: BaselineOrgPolicy{},
	})
}

// AuthRouter builds the same production router shape with in-memory seams for
// the modules a focused test does not exercise.
func AuthRouter(auth *usecase.AuthUsecase, limiter *ratelimit.Limiter) *handler.Router {
	if auth == nil {
		auth = AuthUsecase(emptyUserStore{}, emptyUserStore{}, captcha.NewMemoryStore(),
			lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention),
			tenantadmission.NewStubAdmission())
	}
	return handler.NewRouterWithDeps(handler.RouterDeps{
		Surface:    httpsurface.New(httpsurface.Deps{}),
		Auth:       auth,
		Limiter:    limiter,
		Challenges: mfachallenge.NewMemoryStore(),
		SessionIss: sessionissue.NewStub(sso.NewMemoryStore()),
	})
}

// Package testsupport holds the in-memory adapters used by auth-service
// tests. Tests assemble the same complete dependency values as production;
// no module is constructed with a nil adapter and no request relies on a
// fallback that production cannot take.
package testsupport

import (
	"context"
	"errors"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/accountrecovery"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/orgmfapolicy"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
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
func (emptyUserStore) GetByID(context.Context, string) (*domain.User, error)        { return nil, ErrNoUser }
func (emptyUserStore) ExistsByPhone(context.Context, string) (bool, error)          { return false, nil }
func (emptyUserStore) ExistsByEmail(context.Context, string) (bool, error)          { return false, nil }
func (emptyUserStore) Create(context.Context, *domain.User) error                   { return ErrNoUser }
func (emptyUserStore) RecordLogin(context.Context, string, string, time.Time) error { return ErrNoUser }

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

// NoopRecovery satisfies the login module's recovery seam for tests that do
// not exercise account recovery. It is a real adapter, not a nil fallback.
type NoopRecovery struct{}

func (NoopRecovery) RequestReset(context.Context, accountrecovery.ResetRequest) error { return nil }
func (NoopRecovery) RequestVerification(context.Context, string, string, string) error {
	return nil
}
func (NoopRecovery) ResendVerification(context.Context, accountrecovery.ResendRequest) error {
	return nil
}
func (NoopRecovery) VerifyEmail(context.Context, string) error        { return nil }
func (NoopRecovery) Reset(context.Context, string, string) error      { return nil }

// AuthRouterOptions overrides the baseline in-memory adapters for a focused
// test. Every field that is left zero keeps the baseline value.
type AuthRouterOptions struct {
	Issuer     string
	Auditor    *notify.Auditor
	Recovery   handler.RecoveryService
	MFA        handler.MFAVerifier
	MFASubject handler.MFASubjectResolver
	Challenges mfachallenge.Store
	SessionIss *sessionissue.Issuer
}

// AuthRouter builds the same complete router shape as production. Tests and
// production cross the same construction interface; there is no setter path.
func AuthRouter(auth *usecase.AuthUsecase, limiter *ratelimit.Limiter,
	opts ...AuthRouterOptions) *handler.Router {
	if auth == nil {
		auth = AuthUsecase(emptyUserStore{}, emptyUserStore{}, captcha.NewMemoryStore(),
			lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention),
			tenantadmission.NewStubAdmission())
	}
	sessions := sso.NewMemoryStore()
	deps := handler.RouterDeps{
		Surface:    httpsurface.New(httpsurface.Deps{}),
		Auth:       auth,
		Limiter:    limiter,
		Auditor:    notify.NewAuditor(&notify.NoopQueue{}),
		Recovery:   NoopRecovery{},
		MFA:        mfa.NewManager("IAM", mfa.NewMemorySecretStore()),
		MFASubject: handler.NewMFASubject(sessions),
		Challenges: mfachallenge.NewMemoryStore(),
		SessionIss: sessionissue.NewStub(sessions),
	}
	if len(opts) > 0 {
		o := opts[0]
		if o.Issuer != "" {
			deps.Issuer = o.Issuer
		}
		if o.Auditor != nil {
			deps.Auditor = o.Auditor
		}
		if o.Recovery != nil {
			deps.Recovery = o.Recovery
		}
		if o.MFA != nil {
			deps.MFA = o.MFA
		}
		if o.MFASubject != nil {
			deps.MFASubject = o.MFASubject
		}
		if o.Challenges != nil {
			deps.Challenges = o.Challenges
		}
		if o.SessionIss != nil {
			deps.SessionIss = o.SessionIss
		}
	}
	return handler.NewRouter(deps)
}

// NewRecovery builds a complete account recovery module with in-memory seams.
// Production and tests cross the same construction interface.
func NewRecovery(users interface {
	accountrecovery.UserReader
	accountrecovery.UserWriter
}, admission tenantadmission.TenantAdmission, sessions sso.Store,
	mailer mail.Mailer) *accountrecovery.Service {
	if mailer == nil {
		mailer = &mail.NoopMailer{}
	}
	return accountrecovery.NewService(accountrecovery.Deps{
		Users: users, Writer: users, Store: accountrecovery.NewMemoryStore(),
		Throttle: ratelimit.NewNoop(), Captchas: captcha.NewGate(captcha.NewMemoryStore()),
		Mailer: mailer, Admission: admission, Completion: accountrecovery.NewMemoryCompletion(users, users), Sessions: sessions,
		PagesURL: "http://localhost:5173",
		Auditor:  notify.NewAuditor(&notify.NoopQueue{}), Renderer: mail.NewTemplateRenderer(),
		Brands:  tenantbranding.StaticReader{Config: tenantbranding.Default("t1")},
		MinWait: 0,
	})
}

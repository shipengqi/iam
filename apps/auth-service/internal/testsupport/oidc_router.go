// Package testsupport holds the in-memory adapters used by auth-service
// tests. Tests assemble the same complete dependency values as production;
// no module is constructed with a nil adapter and no request relies on a
// fallback that production cannot take.
package testsupport

import (
	"context"
	"errors"

	"github.com/iam-platform/iam/apps/auth-service/internal/authz"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/consent"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/identity"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/oauthauthorization"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/apps/auth-service/internal/parstore"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionlogout"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/notify"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/gdpr"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
	"github.com/iam-platform/iam/packages/go/platform/platformauth"
	"github.com/iam-platform/iam/packages/go/rbac"
)

var errNoClient = errors.New("testsupport: client not registered")

// DenyClientReader is the fail-closed client seam for tests that do not
// exercise client registration. It is a real adapter, not a nil fallback.
type DenyClientReader struct{}

func (DenyClientReader) GetByClientID(context.Context, string, string) (*oidc.Client, error) {
	return nil, errNoClient
}

// ActiveStates is the in-memory StateReader used by protocol-focused tests.
type ActiveStates struct{}

func (ActiveStates) UserActive(context.Context, string, string) (bool, error) { return true, nil }

// DenyPolicies is the fail-closed policy adapter for unrelated protocol tests.
type DenyPolicies struct{}

func (DenyPolicies) Evaluate(context.Context, string, string, string, string, string, map[string]any) (rbac.Decision, error) {
	return rbac.Decision{}, nil
}

type NoPlatform struct{}

func (NoPlatform) Authorize(context.Context, string, string, string, string) (platformauth.Authority, error) {
	return platformauth.Authority{}, nil
}

// ResourceClients uses the real confidential client authenticator in HTTP tests.
func ResourceClients(tenant, clientID, secret string, audiences []string) *ResourceClientReader {
	hash, err := passwordhash.Default().Hash(secret)
	if err != nil {
		panic(err)
	}
	return &ResourceClientReader{Client: &oidc.Client{TenantID: tenant, ClientID: clientID,
		ClientType: "confidential", TokenEndpointAuthMethod: "client_secret_basic",
		SecretHash: hash, Status: "active", ResourceAudiences: audiences}}
}

type ResourceClientReader struct{ Client *oidc.Client }

func (r *ResourceClientReader) GetByClientID(_ context.Context, tenant, clientID string) (*oidc.Client, error) {
	if r.Client.TenantID != tenant || r.Client.ClientID != clientID {
		return nil, errNoClient
	}
	return r.Client, nil
}

// OIDCRouterOptions overrides the baseline in-memory adapters for a focused
// test. Every field left zero keeps the baseline value.
type OIDCRouterOptions struct {
	Surface        *httpsurface.Surface
	Flow           *oidc.Flow
	Keys           *oidc.KeyManager
	Clients        handler.ClientReader
	Auth           *usecase.AuthUsecase
	Issuer         string
	Admission      tenantadmission.TenantAdmission
	Limiter        *ratelimit.Limiter
	Auditor        *notify.Auditor
	Sessions       sso.Store
	SessionIss     *sessionissue.Issuer
	Revocation     platformcred.SubjectRevocation
	SessionClients sso.ClientIndex
	// Consents 是 OAuth 同意记录；零值使用内存存储。用例需要断言
	// 「拒绝的请求没有写入 grant」时必须显式注入同一个实例。
	Consents      *consent.Service
	Backchannel   handler.LogoutNotifier
	Authorization *authz.Module
	States        identity.StateReader
	Recovery      handler.RecoveryService
	GDPR          *gdpr.Service
	// Pushed 是 PAR 存储；零值使用内存后端，与生产同一实现。
	Pushed parstore.Store
	// Permissions 是 scope 交集签发的权限来源；测试默认放行其请求的权限码。
	Permissions handler.PermissionReader
	// DPoPVerify 注入 DPoP 证明校验器；零值表示不接受 DPoP 请求头。
	DPoPVerify handler.DPoPVerifier
}

// OIDCRouter builds the same complete module shape as production. Tests and
// production cross the same construction interface; there is no setter path.
func OIDCRouter(opts OIDCRouterOptions) *handler.OIDCRouter {
	adm := opts.Admission
	if adm == nil {
		adm = tenantadmission.NewStubAdmission()
	}
	issuer := opts.Issuer
	if issuer == "" {
		issuer = "https://auth.example.com"
	}
	keys := opts.Keys
	if keys == nil {
		keys = oidc.NewKeyManager(issuer, oidc.NewTestGate(nil, nil, nil, ""))
	}
	clients := opts.Clients
	if clients == nil {
		clients = DenyClientReader{}
	}
	sessions := opts.Sessions
	if sessions == nil {
		sessions = sso.NewMemoryStore()
	}
	limiter := opts.Limiter
	if limiter == nil {
		limiter = ratelimit.NewNoop()
	}
	auth := opts.Auth
	if auth == nil {
		auth = AuthUsecase(emptyUserStore{}, emptyUserStore{}, captcha.NewMemoryStore(),
			lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention), adm)
	}
	flow := opts.Flow
	if flow == nil {
		flow = oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(), keys, adm, clients)
	}
	revocation := opts.Revocation
	if revocation == nil {
		revocation = platformcred.New(platformcred.NewMemorySink(), nil, oidc.DefaultRevocationTTL)
	}
	sessionIss := opts.SessionIss
	if sessionIss == nil {
		sessionIss = sessionissue.NewStub(sessions)
	}
	sessionClients := opts.SessionClients
	if sessionClients == nil {
		sessionClients = sso.NewMemoryClientIndex()
	}
	auditor := opts.Auditor
	if auditor == nil {
		auditor = notify.NewAuditor(&notify.NoopQueue{})
	}
	states := opts.States
	if states == nil {
		states = ActiveStates{}
	}
	authorization := opts.Authorization
	if authorization == nil {
		authorization = authz.New(authz.Deps{Verifier: keys, States: states, Admission: adm,
			Policies: DenyPolicies{}, Platform: NoPlatform{}, DPoP: opts.DPoPVerify})
	}

	recovery := opts.Recovery
	if recovery == nil {
		recovery = NoopRecovery{}
	}
	surface := opts.Surface
	if surface == nil {
		surface = httpsurface.New(httpsurface.Deps{Admission: adm})
	}
	gdprService := opts.GDPR
	if gdprService == nil {
		gdprService = gdpr.New(gdpr.NewMemoryStore(), sessions)
	}
	pushed := opts.Pushed
	if pushed == nil {
		pushed = parstore.New(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))
	}
	permissions := opts.Permissions
	if permissions == nil {
		permissions = PermissivePermissions{}
	}
	consents := opts.Consents
	if consents == nil {
		consents = consent.New(&consent.MemoryStore{})
	}
	coordinator := sessionlogout.New(sessionlogout.Deps{Sessions: sessions, Revocation: revocation, Clients: clients, SessionClients: sessionClients, Notifier: opts.Backchannel})
	oauth := oauthauthorization.New(oauthauthorization.Deps{
		Flow:           flow,
		Clients:        clients,
		Admission:      adm,
		Completion:     auth.Completion(),
		Sessions:       sessions,
		Transactions:   sessionIss.Transactions(),
		SessionClients: sessionClients,
		Consents:       consents,
		Pushed:         pushed,
		Permissions:    permissions,
		ConsentBase:    "http://localhost:8080/pages",
	})
	identityResolver := identity.New(identity.Deps{Verifier: oidcUserinfoVerifier{keys: keys}, States: states, Admission: adm})
	accounts := handler.NewAccountRouter(handler.AccountRouterDeps{
		Surface:    surface,
		Auth:       auth,
		Issuer:     issuer,
		Limiter:    limiter,
		Auditor:    auditor,
		Sessions:   sessions,
		SessionIss: sessionIss,
		Logout:     coordinator,
		Clients:    clients,
		Consents:   consents,
		Identity:   identityResolver,
		Subject:    handler.NewSubjectResolver(sessions, keys),
		Recovery:   recovery,
		GDPR:       gdprService,
	})
	return handler.NewOIDCRouter(handler.OIDCRouterDeps{
		Surface:       surface,
		Flow:          flow,
		Keys:          keys,
		Clients:       clients,
		Issuer:        issuer,
		Logout:        coordinator,
		Limiter:       limiter,
		Authorization: authorization,
		Identity:      identityResolver,
		OAuth:         oauth,
		Accounts:      accounts,
		DPoPVerify:    opts.DPoPVerify,
	})
}

// PermissivePermissions 是测试 adapter：按请求原样授予权限码，
// 让不关注 scope 的用例继续验证自己那条语义；关注交集签发的用例显式注入。
type PermissivePermissions struct{}

func (PermissivePermissions) PermissionsFor(_ context.Context, _ string, _ string) ([]string, error) {
	return []string{"*"}, nil
}

type oidcUserinfoVerifier struct{ keys *oidc.KeyManager }

func (v oidcUserinfoVerifier) VerifyToken(ctx context.Context, token string) (oidc.TokenClaims, error) {
	return v.keys.VerifyAccessToken(ctx, token, oidc.UserinfoAudience)
}

package authz_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authz"
	"github.com/iam-platform/iam/apps/auth-service/internal/dpop"
	"github.com/iam-platform/iam/apps/auth-service/internal/identity"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/scopecheck"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/platformauth"
	"github.com/iam-platform/iam/packages/go/rbac"
)

const resourceAudience = "https://orders.example.com"

type verifier struct {
	keys  *oidc.KeyManager
	calls int
	err   error
}

func (v *verifier) VerifyAccessTokenAnyAudience(ctx context.Context, token string) (oidc.TokenClaims, error) {
	v.calls++
	if v.err != nil {
		return oidc.TokenClaims{}, v.err
	}
	return v.keys.VerifyAccessTokenAnyAudience(ctx, token)
}

type states struct {
	active bool
	err    error
	calls  int
}

func (s *states) UserActive(context.Context, string, string) (bool, error) {
	s.calls++
	return s.active, s.err
}

type policies struct {
	allowed                                bool
	calls                                  int
	err                                    error
	tenant, subject, resource, action, org string
	attrs                                  map[string]any
}

func (p *policies) Evaluate(ctx context.Context, tenant, subject, org, resource, action string, attrs map[string]any) (rbac.Decision, error) {
	p.calls++
	p.tenant, p.subject, p.resource, p.action, p.org, p.attrs = tenant, subject, resource, action, org, attrs
	bound, err := db.ResolveTenant(ctx)
	if err != nil || bound != tenant {
		return rbac.Decision{}, errors.New("policy context not bound")
	}
	return rbac.Decision{Allowed: p.allowed, Roles: []string{"current-role"}, Version: 42}, p.err
}

type platform struct {
	calls              int
	authority          platformauth.Authority
	err                error
	target, capability string
}

func (p *platform) Authorize(_ context.Context, _, _, target, capability string) (platformauth.Authority, error) {
	p.calls++
	p.target, p.capability = target, capability
	return p.authority, p.err
}

type proofVerifier struct {
	jkt   string
	err   error
	calls int
}

func (p *proofVerifier) Verify(context.Context, string, string, string, string) (dpop.Proof, error) {
	p.calls++
	return dpop.Proof{JKT: p.jkt}, p.err
}

func setup() (*oidc.KeyManager, *verifier, *states, *policies, *platform) {
	keys := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""), oidc.AdminAudience)
	return keys, &verifier{keys: keys}, &states{active: true}, &policies{allowed: true}, &platform{}
}
func module(v *verifier, s *states, p *policies, g *platform, proof authz.DPoPVerifier) *authz.Module {
	return authz.New(authz.Deps{Verifier: v, States: s, Policies: p, Platform: g, Admission: tenantadmission.NewStubAdmission(), DPoP: proof})
}
func sign(t *testing.T, keys *oidc.KeyManager, claims oidc.TokenClaims) string {
	t.Helper()
	if claims.Subject == "" {
		claims.Subject = "u1"
	}
	if claims.TenantID == "" {
		claims.TenantID = "t1"
	}
	claims.Purpose = "access"
	token, err := keys.SignWithContext(context.Background(), claims, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return token
}
func request(token string) authz.Request {
	return authz.Request{TokenInput: authz.TokenInput{Token: token, TenantID: "t1", Audience: resourceAudience, AllowedAudiences: []string{resourceAudience}},
		Resource: "/orders/:id", Action: "GET", PermissionResource: "orders:read", PermissionAction: "read", OrgID: "org1", Attrs: map[string]string{"env.remote_ip": "192.0.2.1", "iam.permission.resource": "*"}}
}

func TestResourceScopeAndSingleVerification(t *testing.T) {
	narrowed := scopecheck.Narrow("openid orders:read", func(string) bool { return false })
	for _, tc := range []struct {
		name, scope string
		audiences   []string
		allow       bool
		code        string
	}{
		{"covered", "openid orders:read", []string{resourceAudience}, true, ""},
		{"wrong scope", "orders:write", []string{resourceAudience}, false, authz.CodeScopeInsufficient},
		{"builtin only", "openid profile", []string{resourceAudience}, false, authz.CodeScopeInsufficient},
		{"narrowed", narrowed, []string{resourceAudience}, false, authz.CodeScopeInsufficient},
		{"default audience builtin", "openid", []string{oidc.UserinfoAudience}, false, authz.CodeScopeInsufficient},
		{"management audience cannot skip resource scope", "openid", []string{oidc.AdminAudience, resourceAudience}, false, authz.CodeScopeInsufficient},
		{"wildcard", "console:admin", []string{resourceAudience}, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keys, v, s, p, g := setup()
			token := sign(t, keys, oidc.TokenClaims{Audience: tc.audiences[0], Audiences: tc.audiences, Scope: tc.scope, Roles: []string{"stale-role"}})
			req := request(token)
			if tc.audiences[0] == oidc.UserinfoAudience {
				req.Audience = oidc.UserinfoAudience
				req.AllowedAudiences = []string{oidc.UserinfoAudience}
			}
			got := module(v, s, p, g, nil).Authorize(context.Background(), req)
			if got.Allowed != tc.allow || got.ErrorCode != tc.code {
				t.Fatalf("result=%+v", got)
			}
			if v.calls != 1 || g.calls != 0 {
				t.Fatalf("verification=%d platform=%d", v.calls, g.calls)
			}
			if tc.allow {
				if p.calls != 1 || got.PolicyVersion != 42 || len(got.Roles) != 1 || got.Roles[0] != "current-role" || p.subject != "u1" || p.tenant != "t1" || p.resource != "orders:read" || p.action != "read" || p.org != "org1" || p.attrs["env.remote_ip"] != "192.0.2.1" {
					t.Fatalf("result=%+v policy=%+v", got, p)
				}
			} else if p.calls != 0 {
				t.Fatal("scope denial reached policy")
			}
		})
	}
}

func TestResourceIsolationPrecedesPolicyAndPlatform(t *testing.T) {
	for _, tc := range []struct {
		name   string
		claims oidc.TokenClaims
		change func(*authz.Request)
		code   string
	}{
		{"management token", oidc.TokenClaims{Audience: oidc.AdminAudience}, nil, identity.ReasonTokenInvalid},
		{"other audience", oidc.TokenClaims{Audience: "https://billing.example.com"}, nil, identity.ReasonTokenInvalid},
		{"cross tenant", oidc.TokenClaims{Audience: resourceAudience, TenantID: "t2"}, nil, identity.ReasonTenantMismatch},
		{"unregistered audience", oidc.TokenClaims{Audience: resourceAudience}, func(r *authz.Request) { r.AllowedAudiences = nil }, authz.CodeAudienceDenied},
		{"exact audience match", oidc.TokenClaims{Audience: resourceAudience}, func(r *authz.Request) { r.Audience = resourceAudience + "/" }, authz.CodeAudienceDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keys, v, s, p, g := setup()
			g.authority = platformauth.Authority{Platform: true, Allowed: true, Superadmin: true}
			tc.claims.Scope = "console:admin"
			req := request(sign(t, keys, tc.claims))
			if tc.change != nil {
				tc.change(&req)
			}
			got := module(v, s, p, g, nil).Authorize(context.Background(), req)
			if got.Allowed || got.ErrorCode != tc.code || got.UserID != "" || got.TenantID != "" || p.calls != 0 || g.calls != 0 {
				t.Fatalf("result=%+v policy=%d platform=%d", got, p.calls, g.calls)
			}
		})
	}
}

func TestIntrospectionAudienceIntersectionVerifiesOnce(t *testing.T) {
	keys, v, s, p, g := setup()
	token := sign(t, keys, oidc.TokenClaims{Audience: resourceAudience, Scope: "openid"})
	m := module(v, s, p, g, nil)
	got := m.Introspect(context.Background(), authz.TokenInput{Token: token, TenantID: "t1", AllowedAudiences: []string{"other", resourceAudience, "third"}})
	if got.ErrorCode != "" || got.Claims.Subject != "u1" || v.calls != 1 || p.calls != 0 || g.calls != 0 {
		t.Fatalf("inspection=%+v verifies=%d", got, v.calls)
	}
	v.calls = 0
	got = m.Introspect(context.Background(), authz.TokenInput{Token: "malformed", TenantID: "t1", AllowedAudiences: []string{"other", resourceAudience, "third"}})
	if got.ErrorCode != identity.ReasonTokenInvalid || got.Claims.Subject != "" || v.calls != 1 {
		t.Fatalf("inspection=%+v verifies=%d", got, v.calls)
	}
}

func TestAuthoritativeFailuresCloseBothDecisionPaths(t *testing.T) {
	for _, tc := range []struct {
		name                string
		verifyErr, stateErr error
		disabled            bool
		code                string
	}{
		{name: "revoked", verifyErr: oidc.ErrTokenRevoked, code: identity.ReasonTokenRevoked},
		{name: "expired", verifyErr: oidc.ErrTokenExpired, code: identity.ReasonTokenExpired},
		{name: "revocation store", verifyErr: oidc.ErrRevocationUnavailable, code: identity.ReasonStateUnavailable},
		{name: "state store", stateErr: errors.New("offline"), code: identity.ReasonStateUnavailable},
		{name: "disabled", disabled: true, code: identity.ReasonUserDisabled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keys, v, s, p, g := setup()
			v.err = tc.verifyErr
			s.err = tc.stateErr
			s.active = !tc.disabled
			token := sign(t, keys, oidc.TokenClaims{Audience: resourceAudience, Scope: "orders:read"})
			m := module(v, s, p, g, nil)
			got := m.Authorize(context.Background(), request(token))
			inspection := m.Introspect(context.Background(), request(token).TokenInput)
			if got.Allowed || got.ErrorCode != tc.code || inspection.ErrorCode != tc.code || inspection.Claims.Subject != "" || p.calls != 0 || g.calls != 0 {
				t.Fatalf("result=%+v inspection=%+v", got, inspection)
			}
		})
	}
}

func TestPolicyFailureAndDeny(t *testing.T) {
	for _, tc := range []struct {
		name  string
		allow bool
		err   error
		code  string
	}{
		{name: "deny"}, {name: "failure", err: errors.New("offline"), code: identity.ReasonStateUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keys, v, s, p, g := setup()
			p.allowed = tc.allow
			p.err = tc.err
			got := module(v, s, p, g, nil).Authorize(context.Background(), request(sign(t, keys, oidc.TokenClaims{Audience: resourceAudience, Scope: "console:admin"})))
			if got.Allowed || got.ErrorCode != tc.code || p.calls != 1 {
				t.Fatalf("result=%+v", got)
			}
		})
	}
}

func TestDPoPPossessionOnBothDecisionPaths(t *testing.T) {
	for _, tc := range []struct {
		name, cnf, proof, jkt string
		want                  string
	}{
		{"missing", "bound", "", "", authz.CodeDPoPInvalid},
		{"wrong key", "bound", "proof", "other", authz.CodeDPoPInvalid},
		{"unexpected proof", "", "proof", "", authz.CodeDPoPInvalid},
		{"valid", "bound", "proof", "bound", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keys, v, s, p, g := setup()
			pv := &proofVerifier{jkt: tc.jkt}
			m := module(v, s, p, g, pv)
			token := sign(t, keys, oidc.TokenClaims{Audience: resourceAudience, Scope: "orders:read", CNFJKT: tc.cnf})
			req := request(token)
			req.DPoP = tc.proof
			req.DPoPMethod = "GET"
			req.DPoPURL = resourceAudience + "/orders/1"
			result := m.Authorize(context.Background(), req)
			inspection := m.Introspect(context.Background(), req.TokenInput)
			if result.ErrorCode != tc.want || inspection.ErrorCode != tc.want || result.Allowed != (tc.want == "") {
				t.Fatalf("result=%+v inspection=%+v", result, inspection)
			}
		})
	}
}

func TestManagementGrantScopeAndAudience(t *testing.T) {
	keys, v, s, p, g := setup()
	m := module(v, s, p, g, nil)
	token := sign(t, keys, oidc.TokenClaims{Audience: oidc.AdminAudience, Scope: "openid"})
	req := request(token)
	req.TokenInput = authz.TokenInput{Token: token, TenantID: "t1", Mode: authz.Management}
	got := m.Authorize(context.Background(), req)
	if !got.Allowed || p.calls != 1 || g.calls != 1 {
		t.Fatalf("management result=%+v", got)
	}
	g.authority = platformauth.Authority{Platform: true, Allowed: true, Superadmin: true}
	req.TenantID = "t2"
	got = m.Authorize(context.Background(), req)
	if !got.Allowed || !got.PlatformAuthority || got.TenantID != "t2" || got.IdentityTenantID != "t1" || g.target != "t2" || g.capability != "tenant.manage" || p.calls != 1 {
		t.Fatalf("cross-tenant result=%+v grant=%+v", got, g)
	}
	before := g.calls
	got = m.Authorize(domain.WithTenant(context.Background(), "conflicting"), req)
	if got.Allowed || got.ErrorCode != identity.ReasonTenantMismatch || g.calls != before {
		t.Fatalf("conflicting context=%+v", got)
	}
	req.Token = sign(t, keys, oidc.TokenClaims{Audience: resourceAudience, Scope: "console:admin"})
	got = m.Authorize(context.Background(), req)
	if got.Allowed || got.ErrorCode != identity.ReasonTokenInvalid || g.calls != before {
		t.Fatalf("business token on management=%+v", got)
	}
}

package federation

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	saml "github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion/completiontest"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	fedbinding "github.com/iam-platform/iam/packages/go/platform/federation"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

const (
	sloTestIdPEntityID   = "https://idp.example.com"
	sloTestIssuer        = "https://auth.example.com"
	sloTestTenant        = "t_slo"
	sloTestProviderKey   = "corp"
	sloTestSubject       = "alice-subject"
	sloTestNamespace     = "saml:" + sloTestIdPEntityID
	sloTestSLOURL        = sloTestIssuer + "/t/" + sloTestTenant + "/saml/" + sloTestProviderKey + "/slo"
	sloTestOtherTenant   = "t_other"
	sloTestOtherProvider = "other-idp"
)

// sloSink 是带真实会话删除与可注入关键步骤失败的 SubjectRevocation sink。
// 用真实的 platformcred 模块驱动，才能验证 Target/Reason 与失败时的 fail-closed 语义。
type sloSink struct {
	mu         sync.Mutex
	scopes     []platformcred.Scope
	failRevoke error
	failDelete error
	sessions   sso.Store
}

func (s *sloSink) BumpCredentialVersion(context.Context, platformcred.Scope) error { return nil }
func (s *sloSink) RevokeUser(context.Context, platformcred.Scope, time.Duration) error {
	return nil
}
func (s *sloSink) DeleteUserSessions(context.Context, platformcred.Scope) error { return nil }
func (s *sloSink) RevokeFamily(context.Context, platformcred.Scope, time.Duration) error {
	return nil
}
func (s *sloSink) RevokeJTI(context.Context, platformcred.Scope, time.Duration) error { return nil }

func (s *sloSink) RevokeSession(_ context.Context, scope platformcred.Scope, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.scopes = append(s.scopes, scope)
	return s.failRevoke
}

func (s *sloSink) DeleteSession(ctx context.Context, scope platformcred.Scope) error {
	s.mu.Lock()
	fail := s.failDelete
	s.mu.Unlock()
	if fail != nil {
		return fail
	}
	if s.sessions == nil {
		return errors.New("slo test: session store not configured")
	}
	return s.sessions.DeleteByHandle(ctx, scope.TenantID, scope.SessionID)
}

func (s *sloSink) recorded() []platformcred.Scope {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]platformcred.Scope(nil), s.scopes...)
}

type sloFakeResolver struct {
	users   map[string]*domain.User
	err     error
	mu      sync.Mutex
	lookups []string
}

func (r *sloFakeResolver) Resolve(context.Context, string, string, *domain.FederatedIdentity, domain.IdPConfig) (*domain.User, error) {
	return nil, errors.New("slo test: Resolve must not be called")
}

func (r *sloFakeResolver) LookupSubject(_ context.Context, tenantID, providerKey, providerType, subject string, _ domain.IdPConfig) (*domain.User, error) {
	r.mu.Lock()
	r.lookups = append(r.lookups, tenantID+"|"+providerKey+"|"+providerType+"|"+subject)
	r.mu.Unlock()
	if r.err != nil {
		return nil, r.err
	}
	if user, ok := r.users[subject]; ok {
		return user, nil
	}
	return nil, fedbinding.ErrIdentityNotFound
}

func (r *sloFakeResolver) lookupCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.lookups)
}

type sloTestEnv struct {
	svc         *Service
	sessions    sso.Store
	issuer      *sessionissue.Issuer
	sink        *sloSink
	resolver    *sloFakeResolver
	idpKey      *rsa.PrivateKey
	idpCert     *x509.Certificate
	provider    *domain.IdentityProvider
	saml        *SAMLProvider
	replayCache saml.AssertionReplayCache
}

func newSLOTestEnv(t *testing.T, sessions sso.Store, opts ...Option) *sloTestEnv {
	t.Helper()
	if sessions == nil {
		sessions = sso.NewMemoryStore()
	}
	idpKey, idpCert := newSAMLTestKeyPair(t)
	provider := sloTestSAMLProvider(t, sloTestIdPEntityID, idpCert)
	adm := tenantadmission.NewStubAdmission()
	issuer, err := sessionissue.New(adm, sessions)
	if err != nil {
		t.Fatal(err)
	}
	user := &domain.User{ID: "u_alice", TenantID: sloTestTenant, Status: domain.AccountActive, CredentialVersion: 1}
	resolver := &sloFakeResolver{users: map[string]*domain.User{sloTestSubject: user}}
	sink := &sloSink{sessions: sessions}
	revocation := platformcred.New(sink, nil, time.Hour)
	samlProvider, err := NewSAMLProvider(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	allOpts := append([]Option{WithSLORevocation(revocation)}, opts...)
	svc := NewService(
		&fakeProviderStore{providers: map[string]*domain.IdentityProvider{sloTestProviderKey: provider}},
		NewMemoryStateStore(), resolver, issuer, sloTestIssuer, samlProvider,
		completiontest.ForUser(user, adm), allOpts...,
	)
	return &sloTestEnv{
		svc: svc, sessions: sessions, issuer: issuer, sink: sink, resolver: resolver,
		idpKey: idpKey, idpCert: idpCert, provider: provider, saml: samlProvider,
	}
}

func newSAMLTestKeyPair(t *testing.T) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "IAM SLO Test IdP"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

func sloTestMetadataXML(t *testing.T, entityID string, cert *x509.Certificate) string {
	t.Helper()
	metadata := saml.EntityDescriptor{
		EntityID: entityID,
		IDPSSODescriptors: []saml.IDPSSODescriptor{{
			SSODescriptor: saml.SSODescriptor{
				RoleDescriptor: saml.RoleDescriptor{
					ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol",
					KeyDescriptors: []saml.KeyDescriptor{{
						Use: "signing",
						KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{
							X509Certificates: []saml.X509Certificate{{
								Data: base64.StdEncoding.EncodeToString(cert.Raw),
							}},
						}},
					}},
				},
				SingleLogoutServices: []saml.Endpoint{{
					Binding: saml.HTTPRedirectBinding, Location: entityID + "/slo",
				}},
			},
			SingleSignOnServices: []saml.Endpoint{{
				Binding: saml.HTTPRedirectBinding, Location: entityID + "/sso",
			}},
		}},
	}
	raw, err := xml.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func sloTestSAMLProvider(t *testing.T, entityID string, cert *x509.Certificate) *domain.IdentityProvider {
	t.Helper()
	cfg, err := json.Marshal(domain.IdPConfig{SAML: &domain.SAMLIdPConfig{
		MetadataXML: sloTestMetadataXML(t, entityID, cert),
		BaseURL:     sloTestIssuer,
	}})
	if err != nil {
		t.Fatal(err)
	}
	return &domain.IdentityProvider{
		ID: "idp_slo", TenantID: sloTestTenant, Key: sloTestProviderKey, Type: "saml",
		Name: "Corp SAML", Config: string(cfg), Status: "active",
	}
}

func samlBinding(providerKey, namespace, subject, sessionIndex string) *sso.FederationBinding {
	return &sso.FederationBinding{
		ProviderKey: providerKey, ProviderType: "saml",
		SourceNamespace: namespace, Subject: subject, SessionIndex: sessionIndex,
	}
}

func (e *sloTestEnv) issueSession(t *testing.T, tenantID, userID string, binding *sso.FederationBinding) sessionissue.Issued {
	t.Helper()
	ctx := context.Background()
	if binding != nil {
		ctx = sso.WithFederationBinding(ctx, *binding)
	}
	ticket, err := e.issuer.Admit(ctx, tenantID)
	if err != nil {
		t.Fatalf("admit: %v", err)
	}
	issued, err := e.issuer.Issue(ctx, ticket,
		authn.NewContext(tenantID, userID, 1, time.Now().UTC(), authn.MethodFederated), false)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	return issued
}

// signedLogoutURL 构造由测试 IdP 签名的 HTTP-Redirect LogoutRequest。
// Destination 固定指向当前测试 SP 的 SLO 端点，签名使用测试 IdP 密钥。
func (e *sloTestEnv) signedLogoutURL(t *testing.T, nameID string, indexes ...string) *url.URL {
	t.Helper()
	return signedSAMLTestLogoutURL(t, e.idpKey, e.idpCert, sloTestIdPEntityID, sloTestSLOURL, nameID, indexes...)
}

func signedSAMLTestLogoutURL(t *testing.T, idpKey *rsa.PrivateKey, idpCert *x509.Certificate,
	idpEntityID, destination, nameID string, indexes ...string) *url.URL {
	t.Helper()
	req := &saml.LogoutRequest{
		ID:           fmt.Sprintf("id-%d", time.Now().UnixNano()),
		Version:      "2.0",
		IssueInstant: time.Now().UTC(),
		Destination:  destination,
		Issuer: &saml.Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  idpEntityID,
		},
		NameID: &saml.NameID{Value: nameID},
	}
	if len(indexes) > 0 {
		req.SessionIndex = &saml.SessionIndex{Value: indexes[0]}
		for _, index := range indexes[1:] {
			req.AdditionalSessionIndexes = append(req.AdditionalSessionIndexes, saml.SessionIndex{Value: index})
		}
	}
	idpSP := &saml.ServiceProvider{
		EntityID: idpEntityID, Key: idpKey, Certificate: idpCert,
		SignatureMethod: dsig.RSASHA256SignatureMethod,
		IDPMetadata:     &saml.EntityDescriptor{EntityID: idpEntityID},
	}
	u, err := idpSP.RedirectLogoutRequestURL(req, "")
	if err != nil {
		t.Fatalf("sign logout request: %v", err)
	}
	return u
}

func (e *sloTestEnv) postSLO(t *testing.T, u *url.URL) (SLOResult, error) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet,
		"/t/"+sloTestTenant+"/saml/"+sloTestProviderKey+"/slo?"+u.RawQuery, nil)
	return e.svc.SAMLSLO(context.Background(), sloTestTenant, sloTestProviderKey, req)
}

func assertSessionAlive(t *testing.T, store sso.Store, tenantID string, issued sessionissue.Issued, want bool) {
	t.Helper()
	_, err := store.Get(context.Background(), tenantID, issued.Session.ID)
	if want && err != nil {
		t.Fatalf("session %s should be alive: %v", issued.Session.Handle, err)
	}
	if !want && !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("session %s should be revoked, got err=%v", issued.Session.Handle, err)
	}
	_, err = store.GetByHandle(context.Background(), tenantID, issued.Session.Handle)
	if want && err != nil {
		t.Fatalf("session handle %s should resolve: %v", issued.Session.Handle, err)
	}
	if !want && !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("session handle %s should be gone, got err=%v", issued.Session.Handle, err)
	}
}

// TestSAMLSLORevokesAllSessionsOfIdentity 覆盖 R04 主路径：IdP 发起的 LogoutRequest
// 只带已验证 NameID（无 Cookie、无 SessionIndex）时，撤销该身份在本租户的全部会话，
// 且不触碰本地密码会话、其他来源/其他 subject、其他租户的会话。
func TestSAMLSLORevokesAllSessionsOfIdentity(t *testing.T) {
	env := newSLOTestEnv(t, nil)
	deviceOne := env.issueSession(t, sloTestTenant, "u_alice", samlBinding(sloTestProviderKey, sloTestNamespace, sloTestSubject, "idx-1"))
	deviceTwo := env.issueSession(t, sloTestTenant, "u_alice", samlBinding(sloTestProviderKey, sloTestNamespace, sloTestSubject, "idx-2"))
	local := env.issueSession(t, sloTestTenant, "u_alice", nil)
	otherProvider := env.issueSession(t, sloTestTenant, "u_alice", samlBinding(sloTestOtherProvider, sloTestNamespace, sloTestSubject, "idx-1"))
	otherSubject := env.issueSession(t, sloTestTenant, "u_alice", samlBinding(sloTestProviderKey, sloTestNamespace, "bob-subject", "idx-1"))
	otherTenant := env.issueSession(t, sloTestOtherTenant, "u_alice", samlBinding(sloTestProviderKey, sloTestNamespace, sloTestSubject, "idx-1"))

	res, err := env.postSLO(t, env.signedLogoutURL(t, sloTestSubject))
	if err != nil {
		t.Fatalf("SAMLSLO: %v", err)
	}
	if !res.IsRequest || res.UserID != "u_alice" {
		t.Fatalf("unexpected SLO result: %+v", res)
	}
	if res.RedirectURL == "" || !strings.Contains(res.RedirectURL, "SAMLResponse=") {
		t.Fatalf("expected signed LogoutResponse redirect, got %q", res.RedirectURL)
	}
	if len(res.RevokedSessions) != 2 {
		t.Fatalf("revoked sessions = %v, want both devices", res.RevokedSessions)
	}

	assertSessionAlive(t, env.sessions, sloTestTenant, deviceOne, false)
	assertSessionAlive(t, env.sessions, sloTestTenant, deviceTwo, false)
	assertSessionAlive(t, env.sessions, sloTestTenant, local, true)
	assertSessionAlive(t, env.sessions, sloTestTenant, otherProvider, true)
	assertSessionAlive(t, env.sessions, sloTestTenant, otherSubject, true)
	assertSessionAlive(t, env.sessions, sloTestOtherTenant, otherTenant, true)

	scopes := env.sink.recorded()
	if len(scopes) != 2 {
		t.Fatalf("revocation scopes = %+v, want 2", scopes)
	}
	handles := map[string]bool{deviceOne.Session.Handle: true, deviceTwo.Session.Handle: true}
	for _, scope := range scopes {
		if scope.Target != platformcred.TargetSession || scope.Reason != platformcred.ReasonLogout ||
			scope.TenantID != sloTestTenant || scope.UserID != "u_alice" || !handles[scope.SessionID] {
			t.Fatalf("unexpected revocation scope: %+v", scope)
		}
	}
	if env.resolver.lookupCount() != 1 {
		t.Fatalf("subject lookups = %d, want 1", env.resolver.lookupCount())
	}
}

// TestSAMLSLOHonorsSessionIndex：带 SessionIndex 时只撤销匹配该索引的会话，
// 同身份的其他设备会话不受影响；不存在的索引是幂等成功。
func TestSAMLSLOHonorsSessionIndex(t *testing.T) {
	env := newSLOTestEnv(t, nil)
	idxOne := env.issueSession(t, sloTestTenant, "u_alice", samlBinding(sloTestProviderKey, sloTestNamespace, sloTestSubject, "idx-1"))
	idxTwo := env.issueSession(t, sloTestTenant, "u_alice", samlBinding(sloTestProviderKey, sloTestNamespace, sloTestSubject, "idx-2"))
	noIndex := env.issueSession(t, sloTestTenant, "u_alice", samlBinding(sloTestProviderKey, sloTestNamespace, sloTestSubject, ""))

	res, err := env.postSLO(t, env.signedLogoutURL(t, sloTestSubject, "idx-1"))
	if err != nil {
		t.Fatalf("SAMLSLO: %v", err)
	}
	if len(res.RevokedSessions) != 1 || res.RevokedSessions[0] != idxOne.Session.Handle {
		t.Fatalf("revoked = %v, want only idx-1", res.RevokedSessions)
	}
	assertSessionAlive(t, env.sessions, sloTestTenant, idxOne, false)
	assertSessionAlive(t, env.sessions, sloTestTenant, idxTwo, true)
	assertSessionAlive(t, env.sessions, sloTestTenant, noIndex, true)

	// 多 SessionIndex 请求：命中 idx-2 与一个不存在索引，只撤销 idx-2。
	res, err = env.postSLO(t, env.signedLogoutURL(t, sloTestSubject, "idx-2", "missing-index"))
	if err != nil {
		t.Fatalf("SAMLSLO multi-index: %v", err)
	}
	if len(res.RevokedSessions) != 1 || res.RevokedSessions[0] != idxTwo.Session.Handle {
		t.Fatalf("revoked = %v, want only idx-2", res.RevokedSessions)
	}
	assertSessionAlive(t, env.sessions, sloTestTenant, idxTwo, false)
	assertSessionAlive(t, env.sessions, sloTestTenant, noIndex, true)

	// 不匹配任何会话的索引不报错，也不影响剩余会话。
	res, err = env.postSLO(t, env.signedLogoutURL(t, sloTestSubject, "idx-unknown"))
	if err != nil || len(res.RevokedSessions) != 0 {
		t.Fatalf("unknown index: res=%+v err=%v", res, err)
	}
	assertSessionAlive(t, env.sessions, sloTestTenant, noIndex, true)
}

// TestSAMLSLOUnknownSubjectIsIdempotent：没有绑定或账号不可用时按无目标幂等成功，
// 不创建账号、不撤销任何会话。
func TestSAMLSLOUnknownSubjectIsIdempotent(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"identity not found", fedbinding.ErrIdentityNotFound},
		{"account not active", fedbinding.ErrAccountNotActive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newSLOTestEnv(t, nil)
			env.resolver.err = tc.err
			existing := env.issueSession(t, sloTestTenant, "u_alice", samlBinding(sloTestProviderKey, sloTestNamespace, sloTestSubject, "idx-1"))

			res, err := env.postSLO(t, env.signedLogoutURL(t, "ghost-subject"))
			if err != nil {
				t.Fatalf("unknown subject must be idempotent success, got %v", err)
			}
			if res.UserID != "" || len(res.RevokedSessions) != 0 || res.RedirectURL == "" {
				t.Fatalf("unexpected result: %+v", res)
			}
			if len(env.sink.recorded()) != 0 {
				t.Fatalf("unexpected revocations: %+v", env.sink.recorded())
			}
			assertSessionAlive(t, env.sessions, sloTestTenant, existing, true)
		})
	}

	t.Run("known subject without sessions", func(t *testing.T) {
		env := newSLOTestEnv(t, nil)
		res, err := env.postSLO(t, env.signedLogoutURL(t, sloTestSubject))
		if err != nil || len(res.RevokedSessions) != 0 {
			t.Fatalf("no sessions: res=%+v err=%v", res, err)
		}
	})
}

// TestSAMLSLOFailsClosedWhenRevocationUnavailable：权威撤销关键步骤失败时返回 503，
// 不删除会话、不返回成功 Redirect，也不继续处理后续会话。
func TestSAMLSLOFailsClosedWhenRevocationUnavailable(t *testing.T) {
	env := newSLOTestEnv(t, nil)
	first := env.issueSession(t, sloTestTenant, "u_alice", samlBinding(sloTestProviderKey, sloTestNamespace, sloTestSubject, "idx-1"))
	second := env.issueSession(t, sloTestTenant, "u_alice", samlBinding(sloTestProviderKey, sloTestNamespace, sloTestSubject, "idx-2"))
	env.sink.failRevoke = errors.New("redis unavailable")

	res, err := env.postSLO(t, env.signedLogoutURL(t, sloTestSubject))
	if err == nil {
		t.Fatalf("expected fail-closed error, got result %+v", res)
	}
	if res.RedirectURL != "" || res.UserID != "" || len(res.RevokedSessions) != 0 {
		t.Fatalf("failure must not produce a success result: %+v", res)
	}
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.HTTPStatus != http.StatusServiceUnavailable ||
		apiErr.Code != response.CodeStateUnavailable {
		t.Fatalf("error = %v, want 503 STATE_UNAVAILABLE", err)
	}
	// 关键步骤失败后非关键删除不会执行，会话仍完整保留。
	assertSessionAlive(t, env.sessions, sloTestTenant, first, true)
	assertSessionAlive(t, env.sessions, sloTestTenant, second, true)
	if got := len(env.sink.recorded()); got != 1 {
		t.Fatalf("revocation attempts = %d, want fail-fast on first", got)
	}
}

type failingListSessionsStore struct {
	sso.Store
	err error
}

func (s *failingListSessionsStore) ListByUser(context.Context, string, string) ([]sso.Session, error) {
	return nil, s.err
}

// TestSAMLSLOFailsClosedWhenSessionListUnavailable：会话索引读取失败同样是 503，
// 不能把「读不到会话」当成「没有会话」而跳过撤销并响应成功。
func TestSAMLSLOFailsClosedWhenSessionListUnavailable(t *testing.T) {
	base := sso.NewMemoryStore()
	store := &failingListSessionsStore{Store: base, err: errors.New("redis timeout")}
	env := newSLOTestEnv(t, store)
	session := env.issueSession(t, sloTestTenant, "u_alice", samlBinding(sloTestProviderKey, sloTestNamespace, sloTestSubject, "idx-1"))

	res, err := env.postSLO(t, env.signedLogoutURL(t, sloTestSubject))
	if err == nil {
		t.Fatalf("expected fail-closed error, got result %+v", res)
	}
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.HTTPStatus != http.StatusServiceUnavailable {
		t.Fatalf("error = %v, want 503", err)
	}
	if len(env.sink.recorded()) != 0 {
		t.Fatalf("must not revoke when session list failed: %+v", env.sink.recorded())
	}
	assertSessionAlive(t, base, sloTestTenant, session, true)
}

// TestSAMLSLOFailsClosedWithoutRevocationWiring：未装配撤销 seam 时 LogoutRequest
// 必须 503，不能退化成只清 Cookie 就当作已登出。
func TestSAMLSLOFailsClosedWithoutRevocationWiring(t *testing.T) {
	idpKey, idpCert := newSAMLTestKeyPair(t)
	provider := sloTestSAMLProvider(t, sloTestIdPEntityID, idpCert)
	sessions := sso.NewMemoryStore()
	adm := tenantadmission.NewStubAdmission()
	issuer, err := sessionissue.New(adm, sessions)
	if err != nil {
		t.Fatal(err)
	}
	user := &domain.User{ID: "u_alice", TenantID: sloTestTenant, Status: domain.AccountActive, CredentialVersion: 1}
	resolver := &sloFakeResolver{users: map[string]*domain.User{sloTestSubject: user}}
	samlProvider, err := NewSAMLProvider(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(
		&fakeProviderStore{providers: map[string]*domain.IdentityProvider{sloTestProviderKey: provider}},
		NewMemoryStateStore(), resolver, issuer, sloTestIssuer, samlProvider,
		completiontest.ForUser(user, adm),
	)
	ctx := sso.WithFederationBinding(context.Background(),
		*samlBinding(sloTestProviderKey, sloTestNamespace, sloTestSubject, "idx-1"))
	ticket, err := issuer.Admit(ctx, sloTestTenant)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := issuer.Issue(ctx, ticket,
		authn.NewContext(sloTestTenant, "u_alice", 1, time.Now().UTC(), authn.MethodFederated), false)
	if err != nil {
		t.Fatal(err)
	}
	u := signedSAMLTestLogoutURL(t, idpKey, idpCert, sloTestIdPEntityID, sloTestSLOURL, sloTestSubject, "idx-1")
	req := httptest.NewRequest(http.MethodGet,
		"/t/"+sloTestTenant+"/saml/"+sloTestProviderKey+"/slo?"+u.RawQuery, nil)
	_, err = svc.SAMLSLO(context.Background(), sloTestTenant, sloTestProviderKey, req)
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.HTTPStatus != http.StatusServiceUnavailable {
		t.Fatalf("error = %v, want 503", err)
	}
	assertSessionAlive(t, sessions, sloTestTenant, issued, true)
}

// TestSAMLSLORejectsReplay：同一 LogoutRequest ID 第二次提交被重放缓存拒绝，
// 且不会撤销期间新建的会话。
func TestSAMLSLORejectsReplay(t *testing.T) {
	env := newSLOTestEnv(t, nil)
	env.saml.SetReplayCache(NewMemoryReplayCache())
	first := env.issueSession(t, sloTestTenant, "u_alice", samlBinding(sloTestProviderKey, sloTestNamespace, sloTestSubject, "idx-1"))

	u := env.signedLogoutURL(t, sloTestSubject, "idx-1")
	res, err := env.postSLO(t, u)
	if err != nil || len(res.RevokedSessions) != 1 {
		t.Fatalf("first logout: res=%+v err=%v", res, err)
	}
	assertSessionAlive(t, env.sessions, sloTestTenant, first, false)

	// 第一次请求被接受后建立的新会话不能被重放的旧请求撤销。
	second := env.issueSession(t, sloTestTenant, "u_alice", samlBinding(sloTestProviderKey, sloTestNamespace, sloTestSubject, "idx-2"))
	_, err = env.postSLO(t, u)
	if err == nil || !errors.Is(err, saml.ErrAssertionReplayed) {
		t.Fatalf("replayed logout error = %v, want ErrAssertionReplayed", err)
	}
	assertSessionAlive(t, env.sessions, sloTestTenant, second, true)
	if got := len(env.sink.recorded()); got != 1 {
		t.Fatalf("replayed request revoked again: %d scopes", got)
	}
}

// TestSAMLSLORejectsUnsignedAndTamperedRequests：未签名或被篡改的 LogoutRequest
// 不得撤销任何会话。
func TestSAMLSLORejectsUnsignedAndTamperedRequests(t *testing.T) {
	env := newSLOTestEnv(t, nil)
	session := env.issueSession(t, sloTestTenant, "u_alice", samlBinding(sloTestProviderKey, sloTestNamespace, sloTestSubject, "idx-1"))

	// 篡改签名：签名参数不再覆盖消息。
	u := env.signedLogoutURL(t, sloTestSubject)
	q := u.Query()
	q.Set("Signature", base64.StdEncoding.EncodeToString([]byte("not-a-valid-signature")))
	u.RawQuery = q.Encode()
	if _, err := env.postSLO(t, u); err == nil {
		t.Fatal("tampered logout request must be rejected")
	}
	assertSessionAlive(t, env.sessions, sloTestTenant, session, true)

	// 无签名（Redirect 绑定只带 SAMLRequest，不带 SigAlg/Signature）。
	unsigned := env.signedLogoutURL(t, sloTestSubject)
	uq := unsigned.Query()
	uq.Del("SigAlg")
	uq.Del("Signature")
	unsigned.RawQuery = uq.Encode()
	if _, err := env.postSLO(t, unsigned); err == nil {
		t.Fatal("unsigned logout request must be rejected")
	}
	assertSessionAlive(t, env.sessions, sloTestTenant, session, true)
	if len(env.sink.recorded()) != 0 {
		t.Fatalf("rejected requests must not revoke: %+v", env.sink.recorded())
	}
}

// TestSAMLSLORevokesDisabledAccountSessions：停用账号仍应能由 IdP 登出清理残留会话。
func TestSAMLSLORevokesDisabledAccountSessions(t *testing.T) {
	env := newSLOTestEnv(t, nil)
	env.resolver.users[sloTestSubject].Status = domain.AccountSuspended
	session := env.issueSession(t, sloTestTenant, "u_alice", samlBinding(sloTestProviderKey, sloTestNamespace, sloTestSubject, "idx-1"))

	res, err := env.postSLO(t, env.signedLogoutURL(t, sloTestSubject))
	if err != nil {
		t.Fatalf("SAMLSLO: %v", err)
	}
	if len(res.RevokedSessions) != 1 {
		t.Fatalf("revoked = %v, want disabled account session revoked", res.RevokedSessions)
	}
	assertSessionAlive(t, env.sessions, sloTestTenant, session, false)
}

// TestMemoryReplayCache 覆盖进程内重放缓存的基本语义。
func TestMemoryReplayCache(t *testing.T) {
	cache := NewMemoryReplayCache()
	expires := time.Now().Add(time.Minute)
	if err := cache.Consume("assertion-1", expires); err != nil {
		t.Fatalf("first consume: %v", err)
	}
	if err := cache.Consume("assertion-1", expires); !errors.Is(err, saml.ErrAssertionReplayed) {
		t.Fatalf("replay error = %v, want ErrAssertionReplayed", err)
	}
	if err := cache.Consume("assertion-2", time.Now().Add(-time.Second)); err == nil {
		t.Fatal("already expired window must be rejected")
	}
}

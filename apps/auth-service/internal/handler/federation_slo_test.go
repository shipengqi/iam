package handler_test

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
	"github.com/iam-platform/iam/apps/auth-service/internal/federation"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

const (
	handlerSLOIssuer    = "https://auth.example.com"
	handlerSLOTenant    = "t1"
	handlerSLOKey       = "corp"
	handlerSLOIdPEntity = "https://idp.example.com"
	handlerSLOSubject   = "alice-subject"
	handlerSLONamespace = "saml:" + handlerSLOIdPEntity
	handlerSLOSLOURL    = handlerSLOIssuer + "/t/" + handlerSLOTenant + "/saml/" + handlerSLOKey + "/slo"
)

type handlerSLOSink struct {
	mu         sync.Mutex
	scopes     []platformcred.Scope
	failRevoke error
	sessions   sso.Store
}

func (s *handlerSLOSink) BumpCredentialVersion(context.Context, platformcred.Scope) error {
	return nil
}
func (s *handlerSLOSink) RevokeUser(context.Context, platformcred.Scope, time.Duration) error {
	return nil
}
func (s *handlerSLOSink) DeleteUserSessions(context.Context, platformcred.Scope) error {
	return nil
}
func (s *handlerSLOSink) RevokeFamily(context.Context, platformcred.Scope, time.Duration) error {
	return nil
}
func (s *handlerSLOSink) RevokeJTI(context.Context, platformcred.Scope, time.Duration) error {
	return nil
}
func (s *handlerSLOSink) RevokeSession(_ context.Context, scope platformcred.Scope, _ time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.scopes = append(s.scopes, scope)
	return s.failRevoke
}
func (s *handlerSLOSink) DeleteSession(ctx context.Context, scope platformcred.Scope) error {
	if s.sessions == nil {
		return errors.New("handler slo test: session store not configured")
	}
	return s.sessions.DeleteByHandle(ctx, scope.TenantID, scope.SessionID)
}
func (s *handlerSLOSink) recorded() []platformcred.Scope {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]platformcred.Scope(nil), s.scopes...)
}

type handlerSLOResolver struct {
	user *domain.User
}

func (r *handlerSLOResolver) Resolve(context.Context, string, string, *domain.FederatedIdentity, domain.IdPConfig) (*domain.User, error) {
	return r.user, nil
}

func (r *handlerSLOResolver) LookupSubject(_ context.Context, tenantID, providerKey, providerType, subject string, _ domain.IdPConfig) (*domain.User, error) {
	if subject != handlerSLOSubject {
		return nil, federation.ErrIdentityNotFound
	}
	return r.user, nil
}

type handlerRevokedCall struct {
	tenantID  string
	userID    string
	sessionID string
}

type handlerSLOEnv struct {
	router   http.Handler
	sessions *sso.MemoryStore
	issuer   *sessionissue.Issuer
	sink     *handlerSLOSink
	revoked  []handlerRevokedCall
	idpKey   *rsa.PrivateKey
	idpCert  *x509.Certificate
}

func newHandlerSLOEnv(t *testing.T) *handlerSLOEnv {
	t.Helper()
	idpKey, idpCert := handlerSLOKeyPair(t)
	sessions := sso.NewMemoryStore()
	adm := tenantadmission.NewStubAdmission()
	issuer, err := sessionissue.New(adm, sessions)
	if err != nil {
		t.Fatal(err)
	}
	user := &domain.User{ID: "u1", TenantID: handlerSLOTenant, Status: domain.AccountActive, CredentialVersion: 1}
	sink := &handlerSLOSink{sessions: sessions}
	revocation := platformcred.New(sink, nil, time.Hour)
	samlProvider, err := federation.NewSAMLProvider(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	provider := handlerSLOSAMLProvider(t, idpCert)
	svc := federation.NewService(
		&fakeFederationProviders{providers: map[string]*domain.IdentityProvider{handlerSLOKey: provider}},
		federation.NewMemoryStateStore(), &handlerSLOResolver{user: user}, issuer,
		handlerSLOIssuer, samlProvider, completiontest.ForUser(user, adm),
		federation.WithSLORevocation(revocation),
	)
	env := &handlerSLOEnv{sessions: sessions, issuer: issuer, sink: sink, idpKey: idpKey, idpCert: idpCert}
	env.router = handler.NewFederationRouter(handler.FederationRouterDeps{
		Surface: httpsurface.New(httpsurface.Deps{}),
		Service: svc, Subjects: handler.NewSubjectResolver(sessions, nil), Limiter: ratelimit.NewNoop(),
		Sessions: sessions,
		Logout:   handlerSLONotifications{env: env},
	})
	return env
}

func handlerSLOKeyPair(t *testing.T) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "Handler SLO Test IdP"},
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

func handlerSLOSAMLProvider(t *testing.T, cert *x509.Certificate) *domain.IdentityProvider {
	t.Helper()
	metadata := saml.EntityDescriptor{
		EntityID: handlerSLOIdPEntity,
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
					Binding: saml.HTTPRedirectBinding, Location: handlerSLOIdPEntity + "/slo",
				}},
			},
			SingleSignOnServices: []saml.Endpoint{{
				Binding: saml.HTTPRedirectBinding, Location: handlerSLOIdPEntity + "/sso",
			}},
		}},
	}
	raw, err := xml.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := json.Marshal(domain.IdPConfig{SAML: &domain.SAMLIdPConfig{
		MetadataXML: string(raw), BaseURL: handlerSLOIssuer,
	}})
	if err != nil {
		t.Fatal(err)
	}
	return &domain.IdentityProvider{
		ID: "idp_slo", TenantID: handlerSLOTenant, Key: handlerSLOKey, Type: "saml",
		Name: "Corp SAML", Config: string(cfg), Status: "active",
	}
}

func (e *handlerSLOEnv) signedLogoutURL(t *testing.T, nameID string, indexes ...string) *url.URL {
	t.Helper()
	req := &saml.LogoutRequest{
		ID:           fmt.Sprintf("id-%d", time.Now().UnixNano()),
		Version:      "2.0",
		IssueInstant: time.Now().UTC(),
		Destination:  handlerSLOSLOURL,
		Issuer: &saml.Issuer{
			Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity",
			Value:  handlerSLOIdPEntity,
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
		EntityID: handlerSLOIdPEntity, Key: e.idpKey, Certificate: e.idpCert,
		SignatureMethod: dsig.RSASHA256SignatureMethod,
		IDPMetadata:     &saml.EntityDescriptor{EntityID: handlerSLOIdPEntity},
	}
	u, err := idpSP.RedirectLogoutRequestURL(req, "")
	if err != nil {
		t.Fatalf("sign logout request: %v", err)
	}
	return u
}

func (e *handlerSLOEnv) issueSession(t *testing.T, userID, subject, sessionIndex string, federated bool) sessionissue.Issued {
	t.Helper()
	ctx := context.Background()
	if federated {
		ctx = sso.WithFederationBinding(ctx, sso.FederationBinding{
			ProviderKey: handlerSLOKey, ProviderType: "saml",
			SourceNamespace: handlerSLONamespace, Subject: subject, SessionIndex: sessionIndex,
		})
	}
	ticket, err := e.issuer.Admit(ctx, handlerSLOTenant)
	if err != nil {
		t.Fatalf("admit: %v", err)
	}
	issued, err := e.issuer.Issue(ctx, ticket,
		authn.NewContext(handlerSLOTenant, userID, 1, time.Now().UTC(), authn.MethodFederated), false)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	return issued
}

func (e *handlerSLOEnv) sloRequest(t *testing.T, u *url.URL, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet,
		"/t/"+handlerSLOTenant+"/saml/"+handlerSLOKey+"/slo?"+u.RawQuery, nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	e.router.ServeHTTP(w, req)
	return w
}

func handlerSLOClearCookie(w *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionissue.CookieName {
			return c
		}
	}
	return nil
}

func assertHandlerSession(t *testing.T, store sso.Store, issued sessionissue.Issued, want bool) {
	t.Helper()
	_, err := store.Get(context.Background(), handlerSLOTenant, issued.Session.ID)
	if want && err != nil {
		t.Fatalf("session %s should be alive: %v", issued.Session.Handle, err)
	}
	if !want && !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("session %s should be revoked, got err=%v", issued.Session.Handle, err)
	}
}

// TestSAMLSLOHandlerRevokesWithoutCookieAndNotifies 覆盖 R04 的无 Cookie 场景：
// 浏览器没有本地 Cookie 时仍撤销服务端会话，成功后触发 Back-Channel 通知。
func TestSAMLSLOHandlerRevokesWithoutCookieAndNotifies(t *testing.T) {
	env := newHandlerSLOEnv(t)
	first := env.issueSession(t, "u1", handlerSLOSubject, "idx-1", true)
	second := env.issueSession(t, "u1", handlerSLOSubject, "idx-2", true)

	w := env.sloRequest(t, env.signedLogoutURL(t, handlerSLOSubject), nil)
	if w.Code != http.StatusFound {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "SAMLResponse=") {
		t.Fatalf("expected LogoutResponse redirect, got %q", loc)
	}
	if header := w.Header().Get("Set-Cookie"); header != "" {
		t.Fatalf("no cookie was sent, must not emit Set-Cookie: %q", header)
	}
	assertHandlerSession(t, env.sessions, first, false)
	assertHandlerSession(t, env.sessions, second, false)
	if len(env.revoked) != 2 {
		t.Fatalf("back-channel notifications = %+v, want 2", env.revoked)
	}
	handles := map[string]bool{first.Session.Handle: true, second.Session.Handle: true}
	for _, call := range env.revoked {
		if call.tenantID != handlerSLOTenant || call.userID != "u1" || !handles[call.sessionID] {
			t.Fatalf("unexpected notification call: %+v", call)
		}
	}
}

// TestSAMLSLOHandlerClearsCookieOnlyForRevokedSession：只清除确实指向本次被撤销
// 会话的 Cookie（或已失效残留 Cookie），不能误清同一浏览器里其他会话的 Cookie。
func TestSAMLSLOHandlerClearsCookieOnlyForRevokedSession(t *testing.T) {
	t.Run("cookie points to revoked session", func(t *testing.T) {
		env := newHandlerSLOEnv(t)
		federated := env.issueSession(t, "u1", handlerSLOSubject, "idx-1", true)
		local := env.issueSession(t, "u1", "", "", false)

		w := env.sloRequest(t, env.signedLogoutURL(t, handlerSLOSubject),
			&http.Cookie{Name: sessionissue.CookieName, Value: federated.Session.ID})
		if w.Code != http.StatusFound {
			t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
		}
		cleared := handlerSLOClearCookie(w)
		if cleared == nil || cleared.MaxAge >= 0 {
			t.Fatalf("expected iam_sso clearing cookie, got %+v", cleared)
		}
		assertHandlerSession(t, env.sessions, federated, false)
		assertHandlerSession(t, env.sessions, local, true)
		if len(env.revoked) != 1 || env.revoked[0].sessionID != federated.Session.Handle {
			t.Fatalf("notifications = %+v", env.revoked)
		}
	})

	t.Run("cookie points to unrelated local session", func(t *testing.T) {
		env := newHandlerSLOEnv(t)
		federated := env.issueSession(t, "u1", handlerSLOSubject, "idx-1", true)
		local := env.issueSession(t, "u1", "", "", false)

		w := env.sloRequest(t, env.signedLogoutURL(t, handlerSLOSubject),
			&http.Cookie{Name: sessionissue.CookieName, Value: local.Session.ID})
		if w.Code != http.StatusFound {
			t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
		}
		if cleared := handlerSLOClearCookie(w); cleared != nil {
			t.Fatalf("unrelated session cookie must not be cleared: %+v", cleared)
		}
		assertHandlerSession(t, env.sessions, federated, false)
		assertHandlerSession(t, env.sessions, local, true)
	})

	t.Run("stale cookie is cleared after successful logout", func(t *testing.T) {
		env := newHandlerSLOEnv(t)
		federated := env.issueSession(t, "u1", handlerSLOSubject, "idx-1", true)

		w := env.sloRequest(t, env.signedLogoutURL(t, handlerSLOSubject),
			&http.Cookie{Name: sessionissue.CookieName, Value: "stale-session-token"})
		if w.Code != http.StatusFound {
			t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
		}
		if cleared := handlerSLOClearCookie(w); cleared == nil || cleared.MaxAge >= 0 {
			t.Fatalf("stale cookie should be cleared, got %+v", cleared)
		}
		assertHandlerSession(t, env.sessions, federated, false)
	})
}

// TestSAMLSLOHandlerUnknownSubjectKeepsLiveCookie：没有匹配绑定时幂等成功，
// 但绝不能因为「登出成功」就清掉当前浏览器里仍然有效的会话 Cookie。
func TestSAMLSLOHandlerUnknownSubjectKeepsLiveCookie(t *testing.T) {
	env := newHandlerSLOEnv(t)
	local := env.issueSession(t, "u1", "", "", false)

	w := env.sloRequest(t, env.signedLogoutURL(t, "ghost-subject"),
		&http.Cookie{Name: sessionissue.CookieName, Value: local.Session.ID})
	if w.Code != http.StatusFound {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if cleared := handlerSLOClearCookie(w); cleared != nil {
		t.Fatalf("unknown subject must not clear a live cookie: %+v", cleared)
	}
	assertHandlerSession(t, env.sessions, local, true)
	if len(env.revoked) != 0 {
		t.Fatalf("unexpected notifications: %+v", env.revoked)
	}
}

// TestSAMLSLOHandlerFailsClosedOnRevocationFailure：权威撤销失败返回 503，
// 不清 Cookie、不触发通知、不返回成功 Redirect。
func TestSAMLSLOHandlerFailsClosedOnRevocationFailure(t *testing.T) {
	env := newHandlerSLOEnv(t)
	federated := env.issueSession(t, "u1", handlerSLOSubject, "idx-1", true)
	env.sink.failRevoke = errors.New("redis unavailable")

	w := env.sloRequest(t, env.signedLogoutURL(t, handlerSLOSubject),
		&http.Cookie{Name: sessionissue.CookieName, Value: federated.Session.ID})
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var envl response.ErrorEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &envl); err != nil {
		t.Fatalf("decode error envelope: %v / %s", err, w.Body.String())
	}
	if envl.Error.Code != response.CodeStateUnavailable {
		t.Fatalf("error.code = %q, want %q", envl.Error.Code, response.CodeStateUnavailable)
	}
	if cleared := handlerSLOClearCookie(w); cleared != nil {
		t.Fatalf("failed revocation must not clear cookie: %+v", cleared)
	}
	if loc := w.Header().Get("Location"); loc != "" {
		t.Fatalf("failed revocation must not redirect: %q", loc)
	}
	if len(env.revoked) != 0 {
		t.Fatalf("failed revocation must not notify: %+v", env.revoked)
	}
	if len(env.sink.recorded()) != 1 {
		t.Fatalf("revocation attempts = %+v", env.sink.recorded())
	}
	assertHandlerSession(t, env.sessions, federated, true)
}

type handlerSLONotifications struct{ env *handlerSLOEnv }

func (n handlerSLONotifications) NotifyRevokedSession(_ context.Context, tenantID, userID, sessionID string) {
	n.env.revoked = append(n.env.revoked, handlerRevokedCall{tenantID: tenantID, userID: userID, sessionID: sessionID})
}

package handler_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
)

type e2Revocation struct {
	scopes []platformcred.Scope
}

func (s *e2Revocation) Revoke(_ context.Context, scope platformcred.Scope) error {
	s.scopes = append(s.scopes, scope)
	return nil
}

type e2Notifier struct {
	calls   int
	tid     string
	uid     string
	sid     string
	clients []string
}

func (n *e2Notifier) NotifySessionLogout(_ context.Context, tenantID, userID, sessionID string, clients []*oidc.Client) error {
	n.calls++
	n.tid, n.uid, n.sid = tenantID, userID, sessionID
	for _, c := range clients {
		n.clients = append(n.clients, c.ClientID)
	}
	return nil
}

func e2Router(t *testing.T) (*handler.OIDCRouter, *handler.Client, *oidc.KeyManager, *e2Revocation, *e2Notifier) {
	t.Helper()
	r, cl, km := newOIDCRouter()
	cl.PostLogoutRedirectURIs = []string{
		"https://app.example.com/logout", "https://app.example.com/logout?tenant=kept",
	}
	cl.BackChannelLogoutURI = "https://app.example.com/backchannel"
	rev := &e2Revocation{}
	r.SetRevocation(rev)
	notifier := &e2Notifier{}
	r.SetBackchannel(notifier)
	return r, cl, km, rev, notifier
}

func e2IDToken(t *testing.T, km *oidc.KeyManager, sid string) string {
	t.Helper()
	token, err := km.Sign(oidc.TokenClaims{Purpose: "id", Subject: "u1", Audience: "app1",
		ClientID: "app1", TenantID: "t_1", SessionID: sid, JTI: "id-jti"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// N20/O10: callback must be an exact registered URI and state must round-trip
// with its original characters intact.
func TestE2EndSessionExactCallbackAndState(t *testing.T) {
	r, _, km, rev, notifier := e2Router(t)
	state := "logout &/# 中文"
	q := url.Values{
		"id_token_hint": {e2IDToken(t, km, "sid1")},
		// client_hint is a hint, not the token itself; it must still match aud.
		"client_hint":              {"app1"},
		"post_logout_redirect_uri": {"https://app.example.com/logout?tenant=kept"},
		"state":                    {state},
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/oauth2/end_session?"+q.Encode(), nil))
	if w.Code != http.StatusFound {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if loc.Scheme+"://"+loc.Host+loc.Path != "https://app.example.com/logout" || loc.Query().Get("tenant") != "kept" {
		t.Fatalf("callback was not used verbatim: %q", w.Header().Get("Location"))
	}
	if loc.Query().Get("state") != state {
		t.Fatalf("state = %q, want %q", loc.Query().Get("state"), state)
	}
	if len(rev.scopes) != 1 || rev.scopes[0].Target != platformcred.TargetSession || rev.scopes[0].SessionID != "sid1" {
		t.Fatalf("revocation scopes = %+v", rev.scopes)
	}
	if notifier.calls != 1 || notifier.sid != "sid1" || len(notifier.clients) != 1 || notifier.clients[0] != "app1" {
		t.Fatalf("backchannel notification = %+v", notifier)
	}
}

// O10: same origin is not sufficient; only registered post-logout URIs are valid.
func TestE2EndSessionRejectsUnregisteredSameOriginCallback(t *testing.T) {
	r, _, km, rev, _ := e2Router(t)
	q := url.Values{
		"id_token_hint": {e2IDToken(t, km, "sid1")}, "client_id": {"app1"},
		"post_logout_redirect_uri": {"https://app.example.com/other/path"},
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/oauth2/end_session?"+q.Encode(), nil))
	if w.Code != http.StatusBadRequest || len(rev.scopes) != 0 {
		t.Fatalf("status=%d scopes=%+v", w.Code, rev.scopes)
	}
}

// A client hint that disagrees with the verified ID token audience is a
// cross-client logout attempt and must be rejected before any revocation.
func TestE2EndSessionRejectsConflictingClientHint(t *testing.T) {
	r, _, km, rev, _ := e2Router(t)
	q := url.Values{
		"id_token_hint": {e2IDToken(t, km, "sid1")}, "client_hint": {"other-client"},
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/oauth2/end_session?"+q.Encode(), nil))
	if w.Code != http.StatusUnauthorized || len(rev.scopes) != 0 {
		t.Fatalf("status=%d scopes=%+v", w.Code, rev.scopes)
	}
}

// Logout without an ID token uses the current SSO cookie session and must not
// clear the cookie belonging to another independent session.
func TestE2EndSessionWithoutHintUsesCurrentCookieSession(t *testing.T) {
	r, _, _, rev, notifier := e2Router(t)
	sessions := sso.NewMemoryStore()
	issuer, err := sessionissue.New(tenantadmission.NewStubAdmission(), sessions)
	if err != nil {
		t.Fatal(err)
	}
	r.SetSSO(sessions, issuer)
	sess, err := sessions.Create(context.Background(), "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	q := url.Values{"client_id": {"app1"}, "state": {"abc"}}
	req := httptest.NewRequest(http.MethodGet, "/oauth2/end_session?"+q.Encode(), nil)
	req.Header.Set("X-Tenant-ID", "t_1")
	req.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: sess.ID})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if len(rev.scopes) != 1 || rev.scopes[0].Target != platformcred.TargetSession || rev.scopes[0].SessionID != sess.ID {
		t.Fatalf("revocation scopes = %+v", rev.scopes)
	}
	if notifier.calls != 1 || notifier.sid != sess.ID {
		t.Fatalf("notifier = %+v", notifier)
	}
	cleared := false
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionissue.CookieName && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("current session cookie must be cleared")
	}
	if strings.Contains(w.Body.String(), "logged out everywhere") {
		t.Fatal("session logout must not become account-wide logout")
	}
}

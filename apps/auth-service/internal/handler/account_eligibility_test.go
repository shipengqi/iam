package handler_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"gorm.io/gorm"
)

func eligibilityRouter(t *testing.T, status string, deleted bool) (*handler.OIDCRouter, string) {
	t.Helper()
	store := newMemStore()
	u := addUser(store, "13800000001", "Str0ng!Pass")
	u.Status = status
	if deleted {
		u.DeletedAt = gorm.DeletedAt{Time: time.Now().UTC(), Valid: true}
	}
	adm := tenantadmission.NewRequestMemoized(tenantadmission.NewStubAdmission())
	uc := testsupport.AuthUsecase(store, store, captcha.NewMemoryStore(),
		lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention), adm)
	km := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	if _, err := km.GenerateKey(""); err != nil {
		t.Fatal(err)
	}
	cl := &handler.Client{
		RedirectURIs: []string{"https://app.example.com/cb"}, Status: "active",
		ClientType: "public", TokenEndpointAuthMethod: "none",
		GrantTypes: []string{"authorization_code", "refresh_token"},
		Scopes:     []string{"openid", "profile"}, ResourceAudiences: []string{oidc.UserinfoAudience},
		TenantID: "t_1", ClientID: "app1", RedirectURI: "https://app.example.com/cb", Name: "app",
	}
	clients := &memClients{clients: map[string]*handler.Client{"t_1:app1": cl}}
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(), km, adm, clients)
	sessions := sso.NewMemoryStore()
	r := testsupport.OIDCRouter(testsupport.OIDCRouterOptions{
		Flow: flow, Keys: km, Clients: clients, Auth: uc,
		Issuer: "https://auth.example.com", Admission: adm,
		Sessions: sessions, SessionIss: sessionissue.NewStub(sessions),
	})
	sess, err := sessions.Create(domain.WithCredentialVersion(context.Background(), 1), "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sessions.Delete(context.Background(), "t_1", sess.ID) })
	return r, sess.ID
}

// TestAuthorizeReuseHonoursAccountEligibility 覆盖 decideSubject 读边界：
// 软删除但 status=active 的账号必须和 suspended 一样不能复用登录态。
func TestAuthorizeReuseHonoursAccountEligibility(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    string
		deleted   bool
		wantCode  int
		wantError bool
	}{
		{name: "active reusable", status: domain.AccountActive, wantCode: http.StatusFound},
		{name: "suspended rejected", status: domain.AccountSuspended, wantCode: http.StatusBadRequest, wantError: true},
		{name: "soft deleted active rejected", status: domain.AccountActive, deleted: true, wantCode: http.StatusBadRequest, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, sessionID := eligibilityRouter(t, tc.status, tc.deleted)
			verifier, _ := oidc.GenerateCodeVerifier()
			q := url.Values{
				"tenant_id": {"t_1"}, "client_id": {"app1"},
				"redirect_uri": {"https://app.example.com/cb"}, "response_type": {"code"},
				"scope": {"openid profile"}, "code_challenge_method": {"S256"},
				"code_challenge": {oidc.CodeChallenge(verifier)}, "prompt": {"none"},
			}
			query := pushAuthorize(t, r, "", q, "")
			req := httptest.NewRequest(http.MethodGet, "/oauth2/authorize?"+query.Encode(), nil)
			req.AddCookie(&http.Cookie{Name: "iam_sso", Value: sessionID})
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != tc.wantCode {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
			if tc.wantError && !strings.Contains(w.Body.String(), "access_denied") {
				t.Fatalf("ineligible account error missing: %s", w.Body.String())
			}
			if !tc.wantError && !strings.Contains(w.Header().Get("Location"), "code=") {
				t.Fatalf("expected authorization code, got %q", w.Header().Get("Location"))
			}
		})
	}
}

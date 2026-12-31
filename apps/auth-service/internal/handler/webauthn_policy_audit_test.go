package handler_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion"
	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion/completiontest"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/apps/auth-service/internal/webauthn"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// TestWebAuthnRegistrationEnforcesAllowedFactors verifies that both
// /api/v1/webauthn/register/begin and /api/v1/webauthn/register/finish enforce
// the unified MFA factor policy (400 when webauthn is disallowed; 503 when
// policy cannot be read).
func TestWebAuthnRegistrationEnforcesAllowedFactors(t *testing.T) {
	user := &domain.User{ID: "u_wa", TenantID: "t1", Username: "alice", Status: domain.AccountActive, CredentialVersion: 1}
	manager, err := webauthn.NewManager(
		webauthn.Config{RPID: "localhost", RPDisplayName: "IAM", RPOrigins: []string{"http://localhost:5173"}},
		fakeWebAuthnUsers{}, &webauthn.MemoryCredentialStore{}, webauthn.NewMemorySessionStore(),
	)
	if err != nil {
		t.Fatal(err)
	}
	adm := tenantadmission.NewStubAdmission()
	sessions := sso.NewMemoryStore()
	issuer, err := sessionissue.New(adm, sessions)
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := issuer.Admit(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	issued, err := issuer.Issue(context.Background(), ticket,
		authn.NewContext("t1", user.ID, 1, time.Now().UTC(), authn.MethodPassword), false)
	if err != nil {
		t.Fatal(err)
	}
	cookieRec := httptest.NewRecorder()
	issued.Write(cookieRec)
	ssoCookie := cookieRec.Result().Cookies()[0]

	for _, tc := range []struct {
		name       string
		allowed    []string
		policyErr  error
		wantStatus int
	}{
		{"totp-only policy rejects webauthn registration", []string{domain.OrgMFAFactorTOTP}, nil, http.StatusBadRequest},
		{"unreadable policy fails closed 503", nil, response.NewAPIError(response.CodeStateUnavailable, "org conflict", nil), http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			comp := authcompletion.New(completiontest.Authority{
				Read:      func(context.Context, string) (*domain.User, error) { return user, nil },
				Admission: adm,
				Factors:   authn.Factors{Password: true, TOTP: true},
				AllowedFactorsFn: func(context.Context, string, string) ([]string, error) {
					return tc.allowed, tc.policyErr
				},
			}, mfachallenge.NewMemoryStore())
			r := handler.NewWebAuthnRouter(handler.WebAuthnRouterDeps{
				Surface:     httpsurface.New(httpsurface.Deps{}),
				Manager:     manager,
				Sessions:    sessions,
				SessionIss:  issuer,
				SelfService: testsupport.StubSelfService(sessions, issuer, comp, manager),
				Keys:        oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, "")),
				Completion:  comp,
				Issuer:      "https://auth.example.com",
				Limiter:     ratelimit.NewNoop(),
			})

			for _, ep := range []struct {
				path string
				body string
			}{
				{"/api/v1/webauthn/register/begin", `{}`},
				{"/api/v1/webauthn/register/finish", `{"session_id":"s1","credential":{"id":"c1"}}`},
			} {
				req := httptest.NewRequest(http.MethodPost, ep.path, strings.NewReader(ep.body))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-Tenant-ID", "t1")
				req.AddCookie(ssoCookie)
				w := httptest.NewRecorder()
				r.ServeHTTP(w, req)
				if w.Code != tc.wantStatus {
					t.Fatalf("%s: status = %d, want %d; body = %s", ep.path, w.Code, tc.wantStatus, w.Body.String())
				}
			}
		})
	}
}

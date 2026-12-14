package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion"
	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion/completiontest"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/federation"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func TestFederationCompletionBeforeCookiesAndRedirects(t *testing.T) {
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte(`<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas"><cas:authenticationSuccess><cas:user>external</cas:user></cas:authenticationSuccess></cas:serviceResponse>`))
	}))
	defer idp.Close()
	for _, tc := range []struct {
		name                                     string
		tenantMFA, userMFA, noLocal, stale, down bool
		status                                   int
	}{
		{name: "ordinary federation keeps actual fed evidence", status: 200},
		{name: "tenant MFA requires local reauthentication", tenantMFA: true, status: 401},
		{name: "user MFA requires local reauthentication", userMFA: true, status: 401},
		{name: "JIT without local credentials needs an administrator", tenantMFA: true, noLocal: true, status: 403},
		{name: "generation changed after identity resolution", stale: true, status: 401},
		{name: "authoritative state unavailable", down: true, status: 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := domain.DefaultTenantConfig()
			cfg.Auth.RequireMFA = tc.tenantMFA
			admission := tenantadmission.NewStubAdmission()
			admission.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
			sessions := sso.NewMemoryStore()
			issuer, err := sessionissue.New(admission, sessions)
			if err != nil {
				t.Fatal(err)
			}
			authority := completiontest.Authority{Admission: admission, Factors: authn.Factors{Password: !tc.noLocal, TOTP: true}, Read: func(context.Context, string) (*domain.User, error) {
				if tc.down {
					return nil, response.NewAPIError(response.CodeStateUnavailable, "account down", nil)
				}
				version := int64(1)
				if tc.stale {
					version = 2
				}
				return &domain.User{ID: "u_federated", TenantID: "t", Status: domain.AccountActive, CredentialVersion: version, MFARequired: tc.userMFA}, nil
			}}
			raw, _ := json.Marshal(domain.IdPConfig{CAS: &domain.CASIdPConfig{BaseURL: idp.URL}})
			service := federation.NewService(&fakeFederationProviders{providers: map[string]*domain.IdentityProvider{"cas": {Key: "cas", Type: "cas", Status: "active", Config: string(raw)}}}, federation.NewMemoryStateStore(), fakeFederationResolver{}, issuer, "http://localhost:18080", nil, authcompletion.New(authority, mfachallenge.NewMemoryStore()))
			begin, err := service.Begin(context.Background(), "t", "cas", "/dashboard?state=rp-state")
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := url.Parse(begin.RedirectURL)
			if err != nil {
				t.Fatal(err)
			}
			callback, err := url.Parse(parsed.Query().Get("service"))
			if err != nil {
				t.Fatal(err)
			}
			state := callback.Query().Get("state")
			surface := httpsurface.New(httpsurface.Deps{Admission: admission})
			router := handler.NewFederationRouter(handler.FederationRouterDeps{Surface: surface, Service: service, Subjects: handler.NewSubjectResolver(sessions, nil), Limiter: ratelimit.NewNoop()})
			req := httptest.NewRequest(http.MethodGet, "/api/v1/federation/cas/callback?ticket=ST-1&format=json&state="+url.QueryEscape(state), nil)
			req.Header.Set("X-Tenant-ID", "t")
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)
			if w.Code != tc.status {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
			if tc.status != 200 {
				if len(w.Result().Cookies()) != 0 || w.Header().Get("Location") != "" {
					t.Fatal("incomplete authentication delivered a cookie/redirect")
				}
				var envelope response.ErrorEnvelope
				if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil {
					t.Fatal(err)
				}
				if tc.tenantMFA || tc.userMFA {
					if !strings.Contains(w.Body.String(), "reauthentication_required") || !strings.Contains(w.Body.String(), "/dashboard?state=rp-state") || strings.Contains(w.Body.String(), "mfa_token") {
						t.Fatal(w.Body.String())
					}
				}
			} else {
				cookies := w.Result().Cookies()
				if len(cookies) == 0 {
					t.Fatal("no completed session")
				}
				session, err := sessions.Get(context.Background(), "t", cookies[0].Value)
				if err != nil {
					t.Fatal(err)
				}
				if !session.AuthContext().Has(authn.MethodFederated) || session.AuthContext().Has(authn.MethodPassword) {
					t.Fatal("federation invented local authentication")
				}
			}
		})
	}
}

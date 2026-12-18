package handler_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/grpcserver"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/sdk"
)

// TestSDKIntrospectAgainstRealHandler 用真实 introspect handler + 真实决策器验证
// Go SDK 的 wire 契约与 fail-closed 语义（不是仅靠 SDK 自己的测试桩）。
func TestSDKIntrospectAgainstRealHandler(t *testing.T) {
	newServer := func(allow bool) *httptest.Server {
		decider := grpcserver.NewServer(grpcserver.ServerDeps{
			Verifier: &introspectVerifier{subject: "u_real", tenant: "t1"},
			States:   &introspectStates{}, Sessions: sso.NewMemoryStore(),
			Admission:  tenantadmission.NewStubAdmission(),
			Revocation: platformcred.New(platformcred.NewMemorySink(), nil, 0), Policies: &introspectPolicy{allow: allow, roles: []string{"viewer"}},
			Platform: introspectPlatform{}, Lockouts: introspectLockouts{},
			LockoutUsers: newMemStore(), Recovery: introspectSender{},
		})
		r := newIntrospectRouter(decider)
		return httptest.NewServer(r)
	}

	t.Run("real decision through SDK client and middleware", func(t *testing.T) {
		srv := newServer(true)
		defer srv.Close()
		inspector, err := sdk.NewHTTPIntrospector(srv.URL, nil, sdk.WithResourceServerCredentials("t1", "resource-server", "test-secret"))
		if err != nil {
			t.Fatal(err)
		}
		d, err := inspector.Decide(context.Background(), sdk.IntrospectInput{
			Token: "jwt", Resource: "/api/v1/orders/:id", Action: "GET",
		})
		if err != nil || !d.Allowed || d.UserID != "u_real" || d.TenantID != "t1" || len(d.Roles) != 1 {
			t.Fatalf("decision = %+v / %v", d, err)
		}

		nextCalled := false
		h := sdk.Require(inspector, "get", func(*http.Request) string { return "/api/v1/orders/:id" }, sdk.DefaultAttrs)(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				nextCalled = true
				got, ok := sdk.DecisionFromContext(r.Context())
				if !ok || got.UserID != "u_real" {
					t.Errorf("context decision = %+v / %v", got, ok)
				}
				w.WriteHeader(http.StatusNoContent)
			}))
		req := httptest.NewRequest(http.MethodGet, "/api/v1/orders/42", nil)
		req.Header.Set("Authorization", "Bearer jwt")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusNoContent || !nextCalled {
			t.Fatalf("status = %d, next = %v", w.Code, nextCalled)
		}
	})

	t.Run("real policy deny becomes 403", func(t *testing.T) {
		srv := newServer(false)
		defer srv.Close()
		inspector, _ := sdk.NewHTTPIntrospector(srv.URL, nil, sdk.WithResourceServerCredentials("t1", "resource-server", "test-secret"))
		nextCalled := false
		h := sdk.Require(inspector, "get", func(*http.Request) string { return "/r" }, nil)(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { nextCalled = true }))
		req := httptest.NewRequest(http.MethodGet, "/r", nil)
		req.Header.Set("Authorization", "Bearer jwt")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden || nextCalled {
			t.Fatalf("status = %d, next = %v", w.Code, nextCalled)
		}
	})

	t.Run("unconfigured introspector is rejected at construction", func(t *testing.T) {
		defer func() {
			if recover() == nil {
				t.Fatal("OIDC module accepted a missing introspector")
			}
		}()
		_ = handler.NewOIDCRouter(handler.OIDCRouterDeps{})
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		defer srv.Close()
		inspector, _ := sdk.NewHTTPIntrospector(srv.URL, nil, sdk.WithResourceServerCredentials("t1", "resource-server", "test-secret"))
		nextCalled := false
		h := sdk.Require(inspector, "get", func(*http.Request) string { return "/r" }, nil)(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { nextCalled = true }))
		req := httptest.NewRequest(http.MethodGet, "/r", nil)
		req.Header.Set("Authorization", "Bearer jwt")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusServiceUnavailable || nextCalled {
			t.Fatalf("status = %d, next = %v", w.Code, nextCalled)
		}
	})
}

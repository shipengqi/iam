package handler_test

import (
	"context"
	"encoding/json"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/webauthn"
	"github.com/iam-platform/iam/packages/go/domain"
)

type fakeWebAuthnUsers struct{}

func (fakeWebAuthnUsers) GetByID(ctx context.Context, tenantID, id string) (*domain.User, error) {
	if tenantID != "t1" || id != "u1" {
		return nil, webauthn.ErrNotFound
	}
	return &domain.User{ID: "u1", TenantID: "t1", Username: "alice", DisplayName: "Alice", Status: "active"}, nil
}

func (fakeWebAuthnUsers) FindByIdentifier(ctx context.Context, tenantID, identifier string) (*domain.User, error) {
	if tenantID == "t1" && identifier == "alice" {
		return fakeWebAuthnUsers{}.GetByID(ctx, tenantID, "u1")
	}
	return nil, webauthn.ErrNotFound
}

func (fakeWebAuthnUsers) SetMFAEnabled(ctx context.Context, tenantID, id string, enabled bool) error {
	return nil
}

func newWebAuthnTestRouter(t *testing.T) (*handler.WebAuthnRouter, *sso.MemoryStore, *sso.Session) {
	t.Helper()
	manager, err := webauthn.NewManager(
		webauthn.Config{RPID: "localhost", RPDisplayName: "IAM", RPOrigins: []string{"http://localhost:5173"}},
		fakeWebAuthnUsers{}, &webauthn.MemoryCredentialStore{}, webauthn.NewMemorySessionStore(),
	)
	if err != nil {
		t.Fatal(err)
	}
	sessions := sso.NewMemoryStore()
	sess, err := sessions.Create(domain.WithCredentialVersion(context.Background(), 1), "t1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	uc := testsupport.AuthUsecase(newMemStore(), newMemStore(), captcha.NewMemoryStore(),
		lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention),
		tenantadmission.NewStubAdmission())
	return handler.NewWebAuthnRouter(handler.WebAuthnRouterDeps{
		Surface: httpsurface.New(httpsurface.Deps{}), Manager: manager, Sessions: sessions,
		SessionIss: sessionissue.NewStub(sessions), Keys: oidc.NewKeyManager("iss", oidc.NewTestGate(nil, nil, nil, "")),
		Completion: uc.Completion(), Limiter: ratelimit.NewNoop()}), sessions, sess
}

func decodeEnvelope(t *testing.T, body []byte) map[string]json.RawMessage {
	t.Helper()
	var envelope struct {
		Success bool                       `json:"success"`
		Data    map[string]json.RawMessage `json:"data"`
		Error   struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !envelope.Success {
		return map[string]json.RawMessage{"error_code": json.RawMessage(`"` + envelope.Error.Code + `"`)}
	}
	return envelope.Data
}

func TestWebAuthnRouterRequiresTenantAndSession(t *testing.T) {
	router, _, _ := newWebAuthnTestRouter(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/register/begin", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("missing tenant: status=%d body=%s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/register/begin", nil)
	req.Header.Set("X-Tenant-ID", "t1")
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("missing session: status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestWebAuthnRouterRegistrationAndCredentialManagement(t *testing.T) {
	router, _, sess := newWebAuthnTestRouter(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/register/begin", nil)
	req.Header.Set("X-Tenant-ID", "t1")
	req.AddCookie(&http.Cookie{Name: "iam_sso", Value: sess.ID})
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("register begin: status=%d body=%s", w.Code, w.Body.String())
	}
	data := decodeEnvelope(t, w.Body.Bytes())
	if !strings.Contains(string(data["session_id"]), `"`) {
		t.Fatalf("missing session_id: %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"challenge"`) {
		t.Fatalf("missing challenge in options: %s", w.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/webauthn/credentials", nil)
	req.Header.Set("X-Tenant-ID", "t1")
	req.AddCookie(&http.Cookie{Name: "iam_sso", Value: sess.ID})
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("list credentials: status=%d body=%s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodDelete, "/api/v1/webauthn/credentials/%21%21%21", nil)
	req.Header.Set("X-Tenant-ID", "t1")
	req.AddCookie(&http.Cookie{Name: "iam_sso", Value: sess.ID})
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("delete invalid id: status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestWebAuthnRouterLoginValidation(t *testing.T) {
	router, _, _ := newWebAuthnTestRouter(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/login/begin",
		strings.NewReader(`{"identifier":"nobody"}`))
	req.Header.Set("X-Tenant-ID", "t1")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown user: status=%d body=%s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/login/finish",
		strings.NewReader(`{"session_id":"nope","credential":{}}`))
	req.Header.Set("X-Tenant-ID", "t1")
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("bad session: status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestCombinedRouterDispatchesWebAuthn(t *testing.T) {
	router, _, sess := newWebAuthnTestRouter(t)
	combined := handler.NewCombinedRouter(handler.CombinedRouterDeps{
		Surface: httpsurface.New(httpsurface.Deps{}), WebAuthn: router,
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/webauthn/credentials", nil)
	req.Header.Set("X-Tenant-ID", "t1")
	req.AddCookie(&http.Cookie{Name: "iam_sso", Value: sess.ID})
	w := httptest.NewRecorder()
	combined.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("combined dispatch: status=%d body=%s", w.Code, w.Body.String())
	}
}

package handler_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	lib "github.com/go-webauthn/webauthn/webauthn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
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

var errCredStoreBoom = errors.New("pgx: connection refused (secret-dsn-host:5432)")

// errorCredStore 让 List 直接返回注入的错误，用于验证 waError 的错误分类。
type errorCredStore struct {
	*webauthn.MemoryCredentialStore
	err error
}

func (s *errorCredStore) List(ctx context.Context, tenantID, userID string) ([]lib.Credential, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.MemoryCredentialStore.List(ctx, tenantID, userID)
}

func newWebAuthnRouterWithCreds(t *testing.T, creds webauthn.CredentialStore) (*handler.WebAuthnRouter, *sso.Session) {
	t.Helper()
	manager, err := webauthn.NewManager(
		webauthn.Config{RPID: "localhost", RPDisplayName: "IAM", RPOrigins: []string{"http://localhost:5173"}},
		fakeWebAuthnUsers{}, creds, webauthn.NewMemorySessionStore(),
	)
	if err != nil {
		t.Fatal(err)
	}
	sessions := sso.NewMemoryStore()
	sess, err := sessions.Create(domain.WithCredentialVersion(
		authn.WithContext(context.Background(),
			authn.NewContext("t1", "u1", 1, time.Now().UTC(), authn.MethodPassword)), 1),
		"t1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	sessionIss := sessionissue.NewStub(sessions)
	completion := testsupport.AuthUsecase(newMemStore(), newMemStore(), captcha.NewMemoryStore(),
		lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention),
		tenantadmission.NewStubAdmission()).Completion()
	return handler.NewWebAuthnRouter(handler.WebAuthnRouterDeps{
		Surface: httpsurface.New(httpsurface.Deps{}), Manager: manager, Sessions: sessions,
		SessionIss:  sessionIss,
		SelfService: testsupport.StubSelfService(sessions, sessionIss, completion, manager),
		Keys:        oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, "")),
		Completion:  completion,
		Issuer:      "https://auth.example.com",
		Limiter:     ratelimit.NewNoop(),
	}), sess
}

// TestWebAuthnRouterFailsClosedOnStoreFailure 是 C5a2-3 中 waError 的行为断言：
// 凭据存储故障必须是 503 STATE_UNAVAILABLE（不再是 400 VALIDATION），
// 且响应体不得回传底层错误原文。
func TestWebAuthnRouterFailsClosedOnStoreFailure(t *testing.T) {
	router, sess := newWebAuthnRouterWithCreds(t, &errorCredStore{
		MemoryCredentialStore: &webauthn.MemoryCredentialStore{},
		err:                   errCredStoreBoom,
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/webauthn/credentials", nil)
	req.Header.Set("X-Tenant-ID", "t1")
	req.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: sess.ID})
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body = %s", w.Code, w.Body.String())
	}
	var env response.ErrorEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v (body = %s)", err, w.Body.String())
	}
	if env.Error.Code != response.CodeStateUnavailable {
		t.Fatalf("error.code = %q, want %q", env.Error.Code, response.CodeStateUnavailable)
	}
	if strings.Contains(w.Body.String(), "pgx") || strings.Contains(w.Body.String(), "5432") {
		t.Fatalf("response must not leak the underlying error, got %s", w.Body.String())
	}
}

// TestWebAuthnRouterPreservesAPIError 守 waError 的透传分支：
// 已经精确分类的 *APIError（例如 403）必须原样返回，不能被折叠成 503。
func TestWebAuthnRouterPreservesAPIError(t *testing.T) {
	apiErr := response.NewAPIError(response.CodeForbidden, "passkey disabled for tenant", nil)
	router, sess := newWebAuthnRouterWithCreds(t, &errorCredStore{
		MemoryCredentialStore: &webauthn.MemoryCredentialStore{},
		err:                   apiErr,
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/webauthn/credentials", nil)
	req.Header.Set("X-Tenant-ID", "t1")
	req.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: sess.ID})
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body = %s", w.Code, w.Body.String())
	}
	var env response.ErrorEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if env.Error.Code != response.CodeForbidden || env.Error.Message != "passkey disabled for tenant" {
		t.Fatalf("api error not passed through: %+v", env.Error)
	}
}

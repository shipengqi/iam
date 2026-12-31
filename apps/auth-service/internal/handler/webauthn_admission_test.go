package handler_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
)

// TestWebAuthnLoginBeginAdmissionDenied 守护 Passkey 登录起点：
// 跨区租户在 BeginLogin 触碰 ceremony 存储之前就被拒绝，错误码与 loginFinish 一致。
func TestWebAuthnLoginBeginAdmissionDenied(t *testing.T) {
	manager, err := webauthn.NewManager(
		webauthn.Config{RPID: "localhost", RPDisplayName: "IAM", RPOrigins: []string{"http://localhost:5173"}},
		fakeWebAuthnUsers{}, &webauthn.MemoryCredentialStore{}, webauthn.NewMemorySessionStore(),
	)
	if err != nil {
		t.Fatal(err)
	}
	adm := tenantadmission.NewStubAdmission()
	adm.SetErr(tenantadmission.RegionDenial())
	sessions := sso.NewMemoryStore()
	issuer, err := sessionissue.New(adm, sessions)
	if err != nil {
		t.Fatal(err)
	}
	completion := testsupport.AuthUsecase(newMemStore(), newMemStore(), captcha.NewMemoryStore(),
		lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention), adm).Completion()
	r := handler.NewWebAuthnRouter(handler.WebAuthnRouterDeps{
		Surface: httpsurface.New(httpsurface.Deps{}), Manager: manager, Sessions: sessions,
		SessionIss:  issuer,
		SelfService: testsupport.StubSelfService(sessions, issuer, completion, manager),
		Keys:        oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, "")),
		Completion:  completion,
		Issuer:      "https://auth.example.com",
		Limiter:     ratelimit.NewNoop(),
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/login/begin",
		strings.NewReader(`{"identifier":"alice"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tenant-ID", "t1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body = %s", w.Code, w.Body.String())
	}
	if adm.CallCount() != 1 {
		t.Fatalf("admission calls = %d, want 1", adm.CallCount())
	}
}

package handler_test

import (
	"encoding/json"
	"github.com/iam-platform/iam/apps/auth-service/internal/accountrecovery"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/grpcserver"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"golang.org/x/crypto/bcrypt"
	"net/http"
	"testing"
	"time"
)

func TestBothPasswordEntrypointsBlockAndSendVerification(t *testing.T) {
	users := newMemStore()
	hash, err := bcrypt.GenerateFromPassword([]byte("Str0ng!Password"), 12)
	if err != nil {
		t.Fatal(err)
	}
	users.add(&domain.User{ID: "u1", TenantID: "t_1", Email: "alice@example.com", Username: "alice", Status: "active", PasswordHash: string(hash)})
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(domain.DefaultTenantConfig(), "", 1))
	caps := captcha.NewMemoryStore()
	uc := usecase.NewAuthUsecase(users, users, caps, lockout.NewService(lockout.NewMemoryStore(), lockout.DefaultPolicy()), adm)
	sessions := sso.NewMemoryStore()
	issuer, err := sessionissue.New(adm, sessions)
	if err != nil {
		t.Fatal(err)
	}
	mailer := &mail.NoopMailer{}
	recovery := accountrecovery.NewService(users, users, accountrecovery.NewMemoryStore(), ratelimit.NewNoop(), captcha.NewGate(caps), mailer, adm, platformcred.New(platformcred.NewMemorySink(), nil, time.Hour), "http://localhost:5173")
	recovery.SetMinWait(0)
	main := handler.NewRouter(uc, captcha.NewGenerator(), caps, ratelimit.NewNoop())
	main.SetRecovery(recovery)
	oidc := handler.NewOIDCRouterWithDeps(handler.OIDCRouterDeps{
		Surface: httpsurface.New(httpsurface.Deps{Admission: adm}), Auth: uc,
		Admission: adm, Limiter: ratelimit.NewNoop(), Sessions: sessions, SessionIss: issuer,
		Revocation:   platformcred.New(platformcred.NewMemorySink(), nil, time.Hour),
		Introspector: grpcserver.NewServer(nil, nil, nil, adm), Recovery: recovery,
	})
	body, _ := json.Marshal(map[string]string{"identifier": "alice@example.com", "password": "Str0ng!Password"})
	for _, entry := range []struct {
		path   string
		router http.Handler
	}{{"/api/v1/auth/login", main}, {"/api/v1/sso/login", oidc}} {
		w := doJSON(t, entry.router, "POST", entry.path, string(body), "t_1")
		var result response.ErrorEnvelope
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if w.Code != http.StatusUnauthorized || result.Error.Code != response.CodeEmailVerificationRequired {
			t.Fatalf("%s: %d %s", entry.path, w.Code, w.Body.String())
		}
		if len(w.Result().Cookies()) != 0 {
			t.Fatalf("%s delivered a cookie before verification", entry.path)
		}
	}
	if mailer.Count() != 2 {
		t.Fatalf("both entrypoints must send verification, got %d", mailer.Count())
	}
}

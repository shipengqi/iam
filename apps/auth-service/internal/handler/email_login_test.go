package handler_test

import (
	"encoding/json"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"golang.org/x/crypto/bcrypt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Check the shipped bootstrap identity with default policy and no SMTP.
func TestBootstrapAdminCanSignInWithoutSMTP(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "configs", "seed.example.json"))
	if err != nil {
		t.Fatal(err)
	}
	var seed struct {
		Users []struct{ ID, Username, Email string }
	}
	if err := json.Unmarshal(raw, &seed); err != nil {
		t.Fatal(err)
	}
	var admin *domain.User
	for _, user := range seed.Users {
		if user.ID == "u-bootstrap-admin" && user.Username == "admin" {
			admin = &domain.User{ID: user.ID, TenantID: "t-bootstrap", Username: user.Username, Email: user.Email, Status: "active"}
		}
	}
	if admin == nil {
		t.Fatal("bootstrap admin missing from example seed")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte("Str0ng!Password"), 12)
	if err != nil {
		t.Fatal(err)
	}
	admin.PasswordHash = string(hash)
	users := newMemStore()
	users.add(admin)
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(domain.DefaultTenantConfig(), "", 1))
	uc := testsupport.AuthUsecase(users, users, captcha.NewMemoryStore(), lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention), adm)
	mailer := &mail.NoopMailer{}
	revocation := platformcred.New(platformcred.NewMemorySink(), nil, time.Hour)
	recovery := testsupport.NewRecovery(users, adm, revocation, mailer)
	router := testsupport.AuthRouter(uc, ratelimit.NewNoop(), testsupport.AuthRouterOptions{Recovery: recovery})
	w := doJSON(t, router, "POST", "/api/v1/auth/login", `{"identifier":"admin","password":"Str0ng!Password"}`, "t-bootstrap")
	if w.Code != http.StatusOK {
		t.Fatalf("bootstrap admin cannot sign in without SMTP: %d %s", w.Code, w.Body.String())
	}
	if len(w.Result().Cookies()) == 0 {
		t.Fatal("bootstrap login did not deliver a session")
	}
	if mailer.Count() != 0 {
		t.Fatal("bootstrap login must not require a verification email")
	}
}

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
	uc := testsupport.AuthUsecase(users, users, caps, lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention), adm)
	sessions := sso.NewMemoryStore()
	issuer, err := sessionissue.New(adm, sessions)
	if err != nil {
		t.Fatal(err)
	}
	mailer := &mail.NoopMailer{}
	revocation := platformcred.New(platformcred.NewMemorySink(), nil, time.Hour)
	recovery := testsupport.NewRecovery(users, adm, revocation, mailer)
	main := testsupport.AuthRouter(uc, ratelimit.NewNoop(), testsupport.AuthRouterOptions{
		Recovery: recovery,
	})
	oidc := testsupport.OIDCRouter(testsupport.OIDCRouterOptions{
		Surface: httpsurface.New(httpsurface.Deps{Admission: adm}), Auth: uc,
		Admission: adm, Sessions: sessions, SessionIss: issuer,
		Revocation: revocation, Introspector: testsupport.DenyIntrospector{}, Recovery: recovery,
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

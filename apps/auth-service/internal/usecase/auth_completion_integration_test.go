package usecase_test

import (
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	fedbinding "github.com/iam-platform/iam/packages/go/platform/federation"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func TestCompletionUsesRealJITFactorAvailabilityAndPolicy(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	store := db.New(gdb)
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.RequireMFA = true
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	users := usecase.NewGormUserStore(store)
	factors := authn.NewGormFactorReader(store)
	uc := usecase.New(usecase.Deps{Reader: users, Writer: users, Captchas: captcha.NewGate(captcha.NewMemoryStore()), Lockout: lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention), Admission: adm, Challenges: mfachallenge.NewMemoryStore(), Factors: factors, OrgPolicies: testsupport.BaselineOrgPolicy{}})
	src := fedbinding.Source{Namespace: "oidc:https://idp.local", ProviderKey: "corp", ProviderType: "oidc", Subject: "jit-external"}
	user, err := fedbinding.NewBindingStore(store).Resolve(ctx, tid, src, domain.IdPConfig{JITProvisioning: true}, &domain.FederatedIdentity{Subject: src.Subject})
	if err != nil {
		t.Fatal(err)
	}
	available, err := factors.Factors(ctx, tid, user.ID)
	if err != nil || available.Password || user.PasswordHash != "" {
		t.Fatalf("JIT invented a local password: %+v %v", available, err)
	}
	subject := authn.NewContext(tid, user.ID, user.CredentialVersion, time.Now().UTC(), authn.MethodFederated)
	_, err = uc.Completion().Finish(ctx, subject, nil)
	var api *response.APIError
	if !errors.As(err, &api) || api.Code != response.CodeForbidden {
		t.Fatalf("JIT MFA: %v", err)
	}
	// The bound external identity remains usable when policy permits single factor.
	cfg.Auth.RequireMFA = false
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 2))
	if _, err := uc.Completion().Finish(ctx, subject, nil); err != nil {
		t.Fatal(err)
	}
	// A credential change on the primary database is visible to completion.
	if err := gdb.Model(&domain.User{}).Where("id = ?", user.ID).UpdateColumn("credential_version", user.CredentialVersion+1).Error; err != nil {
		t.Fatal(err)
	}
	_, err = uc.Completion().Finish(ctx, subject, nil)
	if !errors.As(err, &api) || api.Code != response.CodeUnauthorized {
		t.Fatalf("stale generation: %v", err)
	}
	// Existing local passwords use the ordinary restricted enrollment path.
	local, err := users.GetByID(ctx, uid)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Auth.RequireMFA = true
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 3))
	_, err = uc.Completion().Finish(ctx, authn.NewContext(tid, uid, local.CredentialVersion, time.Now().UTC(), authn.MethodPassword), nil)
	if !errors.As(err, &api) || api.Code != response.CodeMFAEnrollmentRequired {
		t.Fatalf("local enrollment: %v", err)
	}
}

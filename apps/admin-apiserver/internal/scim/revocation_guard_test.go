package scim_test

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/scim"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
)

// 守卫：SCIM PATCH 改手机号必须经 UserService，从而触发凭据撤销。
// 若 users.go 回退为直接 userRepo.Update，本用例会因 sink 无撤销步骤而失败。
func TestSCIMPatchPhoneTriggersCredentialRevocation(t *testing.T) {
	userRepo := repository.NewMemoryUserRepository()
	sink := platformcred.NewMemorySink()
	deps := testsupport.UserServiceDeps(userRepo, repository.NewMemoryOrgRepository(), defaultTenantConfigs{}, testsupport.NewMemberStore(userRepo))
	deps.Revocation = platformcred.New(sink, platformcred.NewMemoryReporter(), time.Hour)
	userSvc := service.NewUserService(deps)

	plain := "scim-revocation-token"
	sum := sha256.Sum256([]byte(plain))
	tokens := &fakeTokenRepo{token: domain.SCIMToken{
		ID: "t_rev", TenantID: "t_test", Name: "rev",
		TokenHash: hex.EncodeToString(sum[:]), CreatedAt: time.Now().UTC(),
	}}
	router := scim.NewRouter(
		userSvc.SCIMProvisioner(repository.NewMemorySCIMGroupRepository(), repository.NewMemorySCIMUserExtRepository()),
		tokens,
	)

	created := request(router, http.MethodPost, "/scim/v2/Users", plain, `{
		"userName":"phone-guard","password":"Passw0rd!2026",
		"phoneNumbers":[{"value":"13700000001","type":"mobile"}]
	}`)
	if created.Code != http.StatusCreated {
		t.Fatalf("create: status=%d body=%s", created.Code, created.Body.String())
	}
	var resource struct {
		ID string `json:"id"`
	}
	decodeJSON(t, created.Body.String(), &resource)

	if steps := sink.Steps(); containsStep(steps, platformcred.StepRevokeUser) {
		t.Fatalf("create must not revoke, steps=%v", steps)
	}

	patched := request(router, http.MethodPatch, "/scim/v2/Users/"+resource.ID, plain,
		`{"Operations":[{"op":"replace","path":"phoneNumbers.value","value":"13700000002"}]}`)
	if patched.Code != http.StatusOK {
		t.Fatalf("patch: status=%d body=%s", patched.Code, patched.Body.String())
	}
	if !containsStep(sink.Steps(), platformcred.StepRevokeUser) {
		t.Fatalf("phone change must revoke credentials via UserService, steps=%v", sink.Steps())
	}
}

func containsStep(steps []string, want string) bool {
	for _, step := range steps {
		if step == want {
			return true
		}
	}
	return false
}

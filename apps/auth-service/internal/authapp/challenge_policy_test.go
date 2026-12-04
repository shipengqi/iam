package authapp

import (
	"context"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// 装配 adapter 只做投影：租户配置里的两个字段必须原样变成 mfachallenge.Policy。
func TestAdmissionChallengePolicyProjectsTenantConfig(t *testing.T) {
	cfg := domain.DefaultTenantConfig()
	cfg.Login.MFAChallengeTTLSeconds = 120
	cfg.Login.MFAChallengeMaxAttempts = 3

	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 7))

	policy, err := admissionChallengePolicy{admission: adm}.ChallengePolicy(context.Background(), "t_1")
	if err != nil {
		t.Fatal(err)
	}
	if policy.TTL != 120*time.Second {
		t.Fatalf("TTL = %v, want 120s", policy.TTL)
	}
	if policy.MaxAttempts != 3 {
		t.Fatalf("MaxAttempts = %d, want 3", policy.MaxAttempts)
	}
}

// 准入失败必须原样上抛：降级为默认策略会静默放宽租户的失败上限。
func TestAdmissionChallengePolicyPropagatesAdmissionError(t *testing.T) {
	denied := response.NewAPIError(response.CodeStateUnavailable, "tenant state unavailable", nil)
	adm := tenantadmission.NewStubAdmission()
	adm.SetErr(denied)

	_, err := admissionChallengePolicy{admission: adm}.ChallengePolicy(context.Background(), "t_1")
	if err == nil {
		t.Fatal("admission failure must be propagated")
	}
	if apiErr, ok := err.(*response.APIError); !ok || apiErr.Code != response.CodeStateUnavailable {
		t.Fatalf("err = %v, want the original 503", err)
	}
}

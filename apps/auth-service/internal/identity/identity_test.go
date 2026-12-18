package identity_test

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/identity"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

type stubVerifier struct {
	claims oidc.TokenClaims
	err    error
	calls  int
}

func (s *stubVerifier) VerifyToken(context.Context, string) (oidc.TokenClaims, error) {
	s.calls++
	return s.claims, s.err
}

type stubStates struct {
	active map[string]bool
	err    error
	calls  int
	ctx    context.Context
}

func (s *stubStates) UserActive(ctx context.Context, _, userID string) (bool, error) {
	s.calls++
	s.ctx = ctx
	if s.err != nil {
		return false, s.err
	}
	return s.active[userID], nil
}

// TestResolveReasons 是 identity seam 上的唯一原因码表测试：
// 五个失败场景只经过 Resolve 一次，调用方不再各自解析错误文本。
func TestResolveReasons(t *testing.T) {
	cases := []struct {
		name          string
		verifyErr     error
		claims        oidc.TokenClaims
		requested     string
		active        bool
		statesErr     error
		wantReason    string
		wantAdmission int
		wantStates    int
		wantDiffers   bool
	}{
		{
			name: "revoked", verifyErr: oidc.ErrTokenRevoked,
			wantReason: identity.ReasonTokenRevoked,
		},
		{
			name: "expired", verifyErr: oidc.ErrTokenExpired,
			wantReason: identity.ReasonTokenExpired,
		},
		{
			name: "account disabled at credential gate", verifyErr: oidc.ErrAccountDisabled,
			wantReason: identity.ReasonUserDisabled,
		},
		{
			name: "revocation unavailable", verifyErr: oidc.ErrRevocationUnavailable,
			wantReason: identity.ReasonStateUnavailable,
		},
		{
			name:   "tenant mismatch",
			claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1"}, requested: "t2", active: true,
			wantReason: identity.ReasonTenantMismatch, wantAdmission: 1, wantStates: 1, wantDiffers: true,
		},
		{
			name:   "disabled user",
			claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1"}, active: false,
			wantReason: identity.ReasonUserDisabled, wantAdmission: 1, wantStates: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			verifier := &stubVerifier{claims: tc.claims, err: tc.verifyErr}
			states := &stubStates{active: map[string]bool{"u1": tc.active}, err: tc.statesErr}
			admission := tenantadmission.NewStubAdmission()
			admission.SetAdmitted(tenantadmission.NewAdmission(domain.DefaultTenantConfig(), "", 7))
			resolver := identity.New(identity.Deps{
				Verifier: verifier, States: states, Admission: admission,
			})

			resolved, reason, _ := resolver.Resolve(context.Background(), "jwt", tc.requested)
			if reason != tc.wantReason {
				t.Fatalf("reason = %q, want %q", reason, tc.wantReason)
			}
			if resolved.TargetDiffers != tc.wantDiffers {
				t.Fatalf("target differs = %v, want %v", resolved.TargetDiffers, tc.wantDiffers)
			}
			if verifier.calls != 1 {
				t.Fatalf("verify calls = %d, want 1", verifier.calls)
			}
			if admission.CallCount() != tc.wantAdmission {
				t.Fatalf("admission calls = %d, want %d", admission.CallCount(), tc.wantAdmission)
			}
			if states.calls != tc.wantStates {
				t.Fatalf("state calls = %d, want %d", states.calls, tc.wantStates)
			}
		})
	}
}

func TestResolveSucceedsWithBoundTenant(t *testing.T) {
	verifier := &stubVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1"}}
	states := &stubStates{active: map[string]bool{"u1": true}}
	admission := tenantadmission.NewStubAdmission()
	admission.SetAdmitted(tenantadmission.NewAdmission(domain.DefaultTenantConfig(), "", 7))
	resolver := identity.New(identity.Deps{Verifier: verifier, States: states, Admission: admission})

	resolved, reason, err := resolver.Resolve(context.Background(), "jwt", "t1")
	if err != nil || reason != "" {
		t.Fatalf("resolve = %q / %v", reason, err)
	}
	if resolved.TenantID != "t1" || resolved.Claims.Subject != "u1" || resolved.TargetDiffers {
		t.Fatalf("resolved = %+v", resolved)
	}
	if got, err := db.ResolveTenant(resolved.TenantCtx); err != nil || got != "t1" {
		t.Fatalf("bound tenant = %q / %v", got, err)
	}
	if got, _ := db.ResolveTenant(states.ctx); got != "t1" {
		t.Fatalf("state lookup used unbound context: %q", got)
	}
	if resolved.Admission.PolicyVersion() != 7 {
		t.Fatalf("policy version = %d, want 7", resolved.Admission.PolicyVersion())
	}
}

// TestResolveRejectsConflictingContext 保护可信边界：上层已绑定其他租户时，
// token 声明不能覆盖，且不再触碰准入与账号状态。
func TestResolveRejectsConflictingContext(t *testing.T) {
	verifier := &stubVerifier{claims: oidc.TokenClaims{Subject: "u1", TenantID: "t1"}}
	states := &stubStates{active: map[string]bool{"u1": true}}
	admission := tenantadmission.NewStubAdmission()
	resolver := identity.New(identity.Deps{Verifier: verifier, States: states, Admission: admission})

	ctx := domain.WithTenant(context.Background(), "t2")
	resolved, reason, _ := resolver.Resolve(ctx, "jwt", "t1")
	if reason != identity.ReasonTenantMismatch {
		t.Fatalf("reason = %q, want mismatch", reason)
	}
	if resolved.Bound || resolved.TenantCtx != nil {
		t.Fatalf("failed bind must not produce a bound context: %+v", resolved)
	}
	if admission.CallCount() != 0 || states.calls != 0 {
		t.Fatalf("conflicting context still touched downstream: admission=%d states=%d",
			admission.CallCount(), states.calls)
	}
}

package orgmfapolicy_test

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/orgmfapolicy"
	"github.com/iam-platform/iam/packages/go/domain"
)

func TestMemoryReaderDefaultsAndLookup(t *testing.T) {
	r := orgmfapolicy.NewMemoryReader()
	ctx := context.Background()
	p, err := r.ForUser(ctx, "t1", "unknown")
	if err != nil || p.RequireMFA || len(p.AllowedFactors) != 2 {
		t.Fatalf("default = %+v, err = %v", p, err)
	}
	r.Set("t1", "u1", orgmfapolicy.Policy{
		RequireMFA:     true,
		AllowedFactors: []string{domain.OrgMFAFactorWebAuthn},
	})
	p, err = r.ForUser(ctx, "t1", "u1")
	if err != nil || !p.RequireMFA || len(p.AllowedFactors) != 1 {
		t.Fatalf("policy = %+v, err = %v", p, err)
	}
	if p.AllowedFactors[0] != domain.OrgMFAFactorWebAuthn {
		t.Fatalf("allowed = %v", p.AllowedFactors)
	}
}

func TestAggregateConflictViaMemoryReader(t *testing.T) {
	// 内存 reader 不聚合；交集冲突在 usecase.decide 中处理。
	// 这里确认 domain 层的交集语义与 fail-closed 前置条件一致。
	got := domain.IntersectAllowedFactors(
		[]string{domain.OrgMFAFactorTOTP},
		[]string{domain.OrgMFAFactorWebAuthn},
	)
	if len(got) != 0 {
		t.Fatalf("conflict = %v, want empty", got)
	}
}

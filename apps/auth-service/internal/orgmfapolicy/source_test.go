package orgmfapolicy_test

import (
	"context"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/orgmfapolicy"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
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

// TestGormReaderQueryIsTenantScoped 是 AUTH-02 的回归测试：
// JOIN orgs / user_orgs 后租户条件必须由 TenantOf 生成表限定形式，
// 且不能因为套 Session{NewDB: true} 被整条丢掉。
func TestGormReaderQueryIsTenantScoped(t *testing.T) {
	store, capture := testsupport.NewDryStore(t)
	reader := orgmfapolicy.NewGormReader(store)

	if _, err := reader.ForUser(context.Background(), "t_alpha", "u1"); err != nil {
		t.Fatalf("for user: %v", err)
	}
	sqls := capture.SQLs()
	if len(sqls) != 1 {
		t.Fatalf("期望单条查询, got %d: %v", len(sqls), sqls)
	}
	sql := sqls[0]
	// 表限定是硬要求：JOIN 后 orgs 与 user_orgs 都有 tenant_id，裸列名会歧义。
	if !strings.Contains(sql, "orgs.tenant_id = t_alpha") {
		t.Errorf("租户条件必须限定到 orgs 且携带当前租户: %s", sql)
	}
	if !strings.Contains(sql, "user_orgs.user_id = u1") {
		t.Errorf("成员条件丢失: %s", sql)
	}
}

// TestGormReaderDoesNotLeakAcrossTenants：不同租户的读取各自只带自己的租户值。
func TestGormReaderDoesNotLeakAcrossTenants(t *testing.T) {
	store, capture := testsupport.NewDryStore(t)
	reader := orgmfapolicy.NewGormReader(store)

	for _, tenantID := range []string{"t_alpha", "t_beta"} {
		if _, err := reader.ForUser(context.Background(), tenantID, "u1"); err != nil {
			t.Fatalf("%s: %v", tenantID, err)
		}
	}
	sqls := capture.SQLs()
	if len(sqls) != 2 {
		t.Fatalf("期望 2 条查询, got %d: %v", len(sqls), sqls)
	}
	for i, tenantID := range []string{"t_alpha", "t_beta"} {
		if !strings.Contains(sqls[i], "orgs.tenant_id = "+tenantID) {
			t.Errorf("第 %d 条查询未绑定 %s: %s", i+1, tenantID, sqls[i])
		}
	}
}

// TestGormReaderFailsClosedWithoutTenant：没有租户上下文不得发出无过滤查询。
func TestGormReaderFailsClosedWithoutTenant(t *testing.T) {
	store, capture := testsupport.NewDryStore(t)
	reader := orgmfapolicy.NewGormReader(store)
	if _, err := reader.ForUser(context.Background(), "", "u1"); err == nil {
		t.Fatal("空租户必须 fail-closed")
	}
	if sqls := capture.SQLs(); len(sqls) != 0 {
		t.Fatalf("fail-closed 时不应发出查询, got %v", sqls)
	}
}

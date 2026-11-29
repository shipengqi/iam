package usecase

import (
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// tenantAvailability 是所有配置读取路径必须经过的唯一 gate。
// 这些测试直接打该 seam，覆盖拒绝规则集中后的全部地域组合。

func TestTenantAvailabilityGate(t *testing.T) {
	cases := []struct {
		name        string
		own         string
		tenant      string
		wantForbid  bool
	}{
		{"matching region passes", "cn-north-1", "cn-north-1", false},
		{"case-insensitive match", "CN-NORTH-1", "cn-north-1", false},
		{"cross region forbidden", "cn-south-1", "cn-north-1", true},
		{"own region unset passes", "", "cn-north-1", false},
		{"tenant region unset passes", "cn-south-1", "", false},
		{"both unset passes", "", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := &GormConfigReader{region: tc.own}
			_, err := r.tenantAvailability(domain.DefaultTenantConfig(), tc.tenant)
			if tc.wantForbid {
				apiErr, ok := err.(*response.APIError)
				if !ok || apiErr.Code != response.CodeForbidden {
					t.Fatalf("expected forbidden, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("expected pass, got %v", err)
			}
		})
	}
}

func TestTenantAvailabilityGateRejectsBeforeParseError(t *testing.T) {
	// 跨地域 + 配置解析失败时，地域拒绝优先（与重构前顺序一致）。
	r := &GormConfigReader{region: "cn-south-1"}
	if _, err := r.tenantAvailability(domain.TenantConfig{}, "cn-north-1"); err == nil {
		t.Fatal("cross-region must be rejected")
	}
}

package accountrecovery

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"gorm.io/gorm"
)

// TestEligibilityRequirementsAreOnePredicate 参数化证明四种恢复资格要求共用
// 同一份「账号可用 + 邮箱渠道」判据：停用/删除对全部要求不可达，邮箱状态只由
// eligibility.go 内声明的等级决定。
func TestEligibilityRequirementsAreOnePredicate(t *testing.T) {
	verifiedAt := time.Now()
	cases := []struct {
		name       string
		user       *domain.User
		ignored    bool
		present    bool
		unverified bool
		verified   bool
	}{
		{name: "nil account"},
		{
			name: "disabled",
			user: &domain.User{Status: "disabled", Email: "a@b.test", EmailVerifiedAt: &verifiedAt},
		},
		{
			name: "deleted",
			user: &domain.User{Status: "active", Email: "a@b.test", EmailVerifiedAt: &verifiedAt, DeletedAt: gorm.DeletedAt{Valid: true}},
		},
		{
			name:    "active without email",
			user:    &domain.User{Status: "active"},
			ignored: true,
		},
		{
			name:       "active with unverified email",
			user:       &domain.User{Status: "active", Email: "a@b.test"},
			ignored:    true,
			present:    true,
			unverified: true,
		},
		{
			name:     "active with verified email",
			user:     &domain.User{Status: "active", Email: "a@b.test", EmailVerifiedAt: &verifiedAt},
			ignored:  true,
			present:  true,
			verified: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, check := range []struct {
				req  emailRequirement
				want bool
				name string
			}{
				{emailIgnored, tc.ignored, "emailIgnored"},
				{emailPresent, tc.present, "emailPresent"},
				{emailUnverified, tc.unverified, "emailUnverified"},
				{emailVerified, tc.verified, "emailVerified"},
			} {
				if got := eligible(tc.user, check.req); got != check.want {
					t.Errorf("%s = %v, want %v", check.name, got, check.want)
				}
			}
		})
	}
}

// TestNoInlineEligibilityCombos 防止四个调用点重新内联账号/邮箱判据：
// CanAuthenticate 与 EmailVerifiedAt 只属于 eligibility.go。
func TestNoInlineEligibilityCombos(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || name == "eligibility.go" {
			continue
		}
		src, err := os.ReadFile(filepath.Join(".", name))
		if err != nil {
			t.Fatal(err)
		}
		text := string(src)
		if strings.Contains(text, "CanAuthenticate()") || strings.Contains(text, "EmailVerifiedAt") {
			t.Errorf("%s 内联了恢复资格判据，改为 eligible(user, requirement)", name)
		}
	}
}

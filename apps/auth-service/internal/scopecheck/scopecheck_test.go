package scopecheck_test

import (
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/scopecheck"
)

func TestCovers(t *testing.T) {
	for _, tc := range []struct {
		scope, resource, action string
		want                    bool
	}{
		{"orders:read profile", "orders:read", "read", true},
		{"orders:read", "orders:write", "write", false},
		{"orders:line:read", "orders:line:read", "read", true},
		{"orders:*", "orders:read", "read", false}, // 应用不得用通配扩大授权面
		{"*", "orders:read", "read", false},
		{"console:admin", "orders:delete", "delete", true}, // IAM 内建权限码是唯一通配
		{"openid profile", "orders:read", "read", false},
		{"", "orders", "read", false},
		{"orders:read", "", "read", false},
	} {
		if got := scopecheck.Covers(tc.scope, tc.resource, tc.action); got != tc.want {
			t.Fatalf("Covers(%q, %q, %q) = %v, want %v", tc.scope, tc.resource, tc.action, got, tc.want)
		}
	}
}

func TestNarrowKeepsOnlyGrantedBusinessCodes(t *testing.T) {
	granted := map[string]bool{"orders:read": true, "console:admin": true}
	got := scopecheck.Narrow("openid profile orders:read orders:write orders:delete console:admin", func(code string) bool {
		return granted[code]
	})
	want := "openid profile orders:read console:admin"
	if got != want {
		t.Fatalf("Narrow = %q, want %q", got, want)
	}
	if got := scopecheck.Narrow("orders:read", nil); got != "" {
		t.Fatalf("nil grant must deny all business codes, got %q", got)
	}
}

func TestBusinessCodesExcludesBuiltins(t *testing.T) {
	got := scopecheck.BusinessCodes("openid profile orders:read console:admin orders:read")
	want := []string{"orders:read", "console:admin"}
	if len(got) != len(want) {
		t.Fatalf("BusinessCodes = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("BusinessCodes = %v, want %v", got, want)
		}
	}
}

func TestSplitCode(t *testing.T) {
	for code, want := range map[string][2]string{
		"orders:read":     {"orders", "read"},
		"orders:line:del": {"orders:line", "del"},
		"plain":           {"plain", ""},
	} {
		resource, action := scopecheck.SplitCode(code)
		if resource != want[0] || action != want[1] {
			t.Fatalf("SplitCode(%q) = %q/%q, want %v", code, resource, action, want)
		}
	}
}

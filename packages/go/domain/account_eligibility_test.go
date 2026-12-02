package domain

import (
	"testing"
	"time"

	"gorm.io/gorm"
)

// TestAccountEligibilityAcrossBoundaries 是跨读边界的同一张表：
// 加载 User 的边界用 CanAuthenticate，只有 SQL 投影的边界用 AccountEligibility。
// 两者必须对同一账号给出完全一致的结论，且组织成员状态从不参与。
func TestAccountEligibilityAcrossBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  string
		deleted bool
		want    bool
	}{
		{name: "active", status: AccountActive, want: true},
		{name: "soft deleted active", status: AccountActive, deleted: true, want: false},
		{name: "suspended", status: AccountSuspended, want: false},
		{name: "suspended and deleted", status: AccountSuspended, deleted: true, want: false},
		{name: "unknown status", status: "mystery", want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deletedAt := gorm.DeletedAt{}
			if tc.deleted {
				deletedAt = gorm.DeletedAt{Time: time.Now().UTC(), Valid: true}
			}
			u := User{Status: tc.status, DeletedAt: deletedAt}
			projection := AccountEligibility{Status: tc.status, Deleted: tc.deleted}
			if got := u.CanAuthenticate(); got != tc.want {
				t.Fatalf("CanAuthenticate = %v, want %v", got, tc.want)
			}
			if got := projection.Eligible(); got != tc.want {
				t.Fatalf("AccountEligibility.Eligible = %v, want %v", got, tc.want)
			}
		})
	}
}

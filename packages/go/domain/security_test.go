package domain

import (
	"testing"
	"time"

	"gorm.io/gorm"
)

func TestUserCanAuthenticate(t *testing.T) {
	deleted := gorm.DeletedAt{Time: time.Now(), Valid: true}
	cases := []struct {
		name string
		user User
		want bool
	}{
		{name: "active account", user: User{Status: AccountActive}, want: true},
		{name: "suspended account", user: User{Status: AccountSuspended}, want: false},
		{name: "soft deleted account", user: User{Status: AccountActive, DeletedAt: deleted}, want: false},
		{name: "unknown status", user: User{Status: "pending"}, want: false},
		{name: "no membership is still authenticatable", user: User{Status: AccountActive, PrimaryMembershipID: nil}, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.user.CanAuthenticate(); got != tc.want {
				t.Fatalf("CanAuthenticate() = %v, want %v", got, tc.want)
			}
		})
	}
}

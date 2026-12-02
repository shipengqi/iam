package credentialgeneration

import (
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
)

func TestNext(t *testing.T) {
	old := domain.User{
		CredentialVersion: 7,
		PasswordHash:      "h",
		Phone:             "p",
		Email:             "e",
		Status:            domain.AccountActive,
	}
	with := func(f func(*domain.User)) domain.User {
		u := old
		f(&u)
		return u
	}

	cases := []struct {
		name        string
		old, next   domain.User
		want        int64
		wantChanged bool
	}{
		{"unchanged", old, with(func(*domain.User) {}), 7, false},
		{"display name edit", old, with(func(u *domain.User) { u.DisplayName = "new" }), 7, false},
		{"avatar edit", old, with(func(u *domain.User) { u.AvatarURL = "new" }), 7, false},
		{"password rotated", old, with(func(u *domain.User) { u.PasswordHash = "h2" }), 8, true},
		{"phone rebound", old, with(func(u *domain.User) { u.Phone = "p2" }), 8, true},
		{"email rebound", old, with(func(u *domain.User) { u.Email = "e2" }), 8, true},
		{"active to suspended", old, with(func(u *domain.User) { u.Status = domain.AccountSuspended }), 8, true},
		{"suspension lifted", with(func(u *domain.User) { u.Status = domain.AccountSuspended }), old, 7, false},
		{"already suspended", with(func(u *domain.User) { u.Status = domain.AccountSuspended }), with(func(u *domain.User) { u.Status = domain.AccountSuspended }), 7, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, changed := Next(tc.old, tc.next)
			if got != tc.want || changed != tc.wantChanged {
				t.Fatalf("Next() = (%d, %v), want (%d, %v)", got, changed, tc.want, tc.wantChanged)
			}
		})
	}
}

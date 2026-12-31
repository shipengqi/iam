package recentauth_test

import (
	"github.com/iam-platform/iam/packages/go/domain/recentauth"
	"testing"
	"time"
)

func TestNamedWindowsAndMissingEvidence(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name          string
		at            time.Time
		version       int64
		methods       []string
		authOK, fedOK bool
	}{
		{"fresh", now, 1, []string{"pwd"}, true, true},
		{"federation boundary", now.Add(-5 * time.Minute), 1, []string{"pwd"}, true, true},
		{"six minutes", now.Add(-6 * time.Minute), 1, []string{"pwd"}, true, false},
		{"authenticator boundary", now.Add(-15 * time.Minute), 1, []string{"pwd"}, true, false},
		{"expired", now.Add(-15*time.Minute - time.Nanosecond), 1, []string{"pwd"}, false, false},
		{"clock skew boundary", now.Add(time.Minute), 1, []string{"pwd"}, true, true},
		{"future", now.Add(time.Minute + time.Nanosecond), 1, []string{"pwd"}, false, false},
		{"missing generation", now, 0, []string{"pwd"}, false, false},
		{"missing methods", now, 1, nil, false, false},
		{"missing time", time.Time{}, 1, []string{"pwd"}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := recentauth.Evidence{CredentialVersion: tc.version, Methods: tc.methods, AuthTime: tc.at}
			if got := recentauth.RequireRecent(ev, now, recentauth.AuthenticatorWindow) == nil; got != tc.authOK {
				t.Fatalf("authenticator = %v", got)
			}
			if got := recentauth.RequireRecent(ev, now, recentauth.FederatedBindingWindow) == nil; got != tc.fedOK {
				t.Fatalf("federation = %v", got)
			}
		})
	}
}

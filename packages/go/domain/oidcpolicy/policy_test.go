package oidcpolicy_test

import (
	"testing"

	"github.com/iam-platform/iam/packages/go/domain/oidcpolicy"
)

// uriCorpus is the single corpus for registration and execution. Every kind
// must agree on it: a URI that one process would register must be one the
// other process would accept at authorize/end-session time.
var uriCorpus = []struct {
	name string
	uri  string
	want bool
}{
	{"https exact", "https://rp.example.com/cb", true},
	{"https query kept", "https://rp.example.com/cb?tenant=t1&state=s", true},
	{"https port", "https://rp.example.com:8443/cb", true},
	{"https trailing slash", "https://rp.example.com/", true},
	{"localhost http", "http://localhost:8080/cb", true},
	{"ipv4 loopback http", "http://127.0.0.1:9000/cb", true},
	{"ipv6 loopback http", "http://[::1]:9000/cb", true},
	{"https loopback", "https://localhost/cb", true},
	{"plain http", "http://rp.example.com/cb", false},
	{"relative", "/cb", false},
	{"scheme only", "https:", false},
	{"no host", "https:///cb", false},
	{"wildcard path", "https://rp.example.com/*", false},
	{"wildcard host", "https://*.example.com/cb", false},
	{"fragment", "https://rp.example.com/cb#frag", false},
	{"userinfo", "https://user@rp.example.com/cb", false},
	{"empty", "", false},
	{"malformed escape", "https://rp.example.com/%zz", false},
}

var kinds = []oidcpolicy.Kind{
	oidcpolicy.Redirect, oidcpolicy.PostLogout, oidcpolicy.BackChannel,
}

func TestValidRedirectCorpus(t *testing.T) {
	for _, kind := range kinds {
		for _, tc := range uriCorpus {
			t.Run(string(kind)+"/"+tc.name, func(t *testing.T) {
				if got := oidcpolicy.ValidRedirect(kind, tc.uri); got != tc.want {
					t.Fatalf("ValidRedirect(%q, %q) = %v, want %v", kind, tc.uri, got, tc.want)
				}
			})
		}
	}
}

// Property: kind never changes the syntax rule for known fields; a registered
// URI stays valid when it is copied between the three fields, and the same
// corruption (fragment or wildcard) is rejected everywhere.
func TestValidRedirectKindsAgree(t *testing.T) {
	for _, tc := range uriCorpus {
		for _, kind := range kinds[1:] {
			if got := oidcpolicy.ValidRedirect(kind, tc.uri); got != oidcpolicy.ValidRedirect(oidcpolicy.Redirect, tc.uri) {
				t.Fatalf("kind %q diverges for %q", kind, tc.uri)
			}
		}
		if !tc.want {
			continue
		}
		for _, corrupted := range []string{tc.uri + "#x", tc.uri + "*"} {
			for _, kind := range kinds {
				if oidcpolicy.ValidRedirect(kind, corrupted) {
					t.Fatalf("corrupted URI %q accepted for kind %q", corrupted, kind)
				}
			}
		}
	}
}

func TestValidRedirectUnknownKindFailsClosed(t *testing.T) {
	if oidcpolicy.ValidRedirect("other", "https://rp.example.com/cb") {
		t.Fatal("unknown field kind must not inherit the redirect rule")
	}
}

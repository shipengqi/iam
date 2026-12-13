package oidcpolicy_test

import (
	"testing"

	"github.com/iam-platform/iam/packages/go/domain/oidcpolicy"
)

var kinds = []oidcpolicy.Kind{
	oidcpolicy.Redirect, oidcpolicy.PostLogout, oidcpolicy.BackChannel,
}

// browserKinds are the fields the user's browser is sent back to; they share
// the loopback HTTP development exception. BackChannel deliberately does not.
var browserKinds = []oidcpolicy.Kind{oidcpolicy.Redirect, oidcpolicy.PostLogout}

type uriCase struct {
	name string
	uri  string
	want bool
}

// syntaxCorpus is kind-independent: absolute URL, exact host, no
// wildcard/userinfo/fragment. Both registration and execution must agree on it.
var syntaxCorpus = []uriCase{
	{"https exact", "https://rp.example.com/cb", true},
	{"https query kept", "https://rp.example.com/cb?tenant=t1&state=s", true},
	{"https port", "https://rp.example.com:8443/cb", true},
	{"https trailing slash", "https://rp.example.com/", true},
	{"https uppercase host and scheme", "HTTPS://RP.Example.COM/cb", true},
	{"https public ipv4", "https://203.0.113.10/backchannel", true},
	{"plain http", "http://rp.example.com/cb", false},
	{"relative", "/cb", false},
	{"scheme only", "https:", false},
	{"no host", "https:///cb", false},
	{"empty hostname", "https://:8443/cb", false},
	{"wildcard path", "https://rp.example.com/*", false},
	{"wildcard host", "https://*.example.com/cb", false},
	{"fragment", "https://rp.example.com/cb#frag", false},
	{"empty fragment", "https://rp.example.com/cb#", false},
	{"userinfo", "https://user@rp.example.com/cb", false},
	{"empty", "", false},
	{"malformed escape", "https://rp.example.com/%zz", false},
}

// browserCorpus is the loopback development exception, shared by the two
// browser-facing kinds only.
var browserCorpus = []uriCase{
	{"localhost http", "http://localhost:8080/cb", true},
	{"localhost https", "https://localhost/cb", true},
	{"loopback ipv4 http", "http://127.0.0.1:9000/cb", true},
	{"loopback ipv4 range http", "http://127.0.0.2:9000/cb", true},
	{"loopback ipv6 http", "http://[::1]:9000/cb", true},
	{"loopback ipv4 mapped ipv6 http", "http://[::ffff:127.0.0.1]:9000/cb", true},
	{"localhost trailing dot http", "http://localhost.:8080/cb", true},
	{"localhost subdomain http", "http://app.localhost:8080/cb", true},
	{"localhost uppercase http", "http://LOCALHOST:8080/cb", true},
	{"loopback https", "https://127.0.0.1:8443/cb", true},
	{"private ipv4 http", "http://10.1.2.3/cb", false},
}

// backChannelCorpus is the server-to-server rule: https only, and no host that
// can only route back into the deployment from auth-service's network position.
var backChannelCorpus = []uriCase{
	{"https exact", "https://rp.example.com/backchannel", true},
	{"https query kept", "https://rp.example.com/backchannel?tenant=t1", true},
	{"https port", "https://rp.example.com:8443/backchannel", true},
	{"https trailing slash", "https://rp.example.com/", true},
	{"https public ipv4", "https://203.0.113.10/backchannel", true},
	{"https public ipv6", "https://[2001:db8::1]/backchannel", true},
	{"localhost http", "http://localhost:8080/backchannel", false},
	{"loopback ipv4 http", "http://127.0.0.1:9000/backchannel", false},
	{"loopback ipv6 http", "http://[::1]:9000/backchannel", false},
	{"plain http public", "http://rp.example.com/backchannel", false},
	{"localhost https", "https://localhost/backchannel", false},
	{"localhost trailing dot https", "https://localhost./backchannel", false},
	{"localhost uppercase https", "https://LOCALHOST/backchannel", false},
	{"localhost subdomain https", "https://auth.localhost/backchannel", false},
	{"localhost escaped https", "https://loc%61lhost/backchannel", false},
	{"loopback ipv4 https", "https://127.0.0.1:8443/backchannel", false},
	{"loopback ipv4 range https", "https://127.9.9.9/backchannel", false},
	{"loopback ipv6 https", "https://[::1]/backchannel", false},
	{"loopback ipv4 mapped ipv6 https", "https://[::ffff:127.0.0.1]/backchannel", false},
	{"private ipv4 10/8", "https://10.1.2.3/backchannel", false},
	{"private ipv4 172.16/12", "https://172.20.1.1/backchannel", false},
	{"private ipv4 192.168/16", "https://192.168.1.10/backchannel", false},
	{"link-local ipv4 metadata", "https://169.254.169.254/backchannel", false},
	{"unspecified ipv4", "https://0.0.0.0/backchannel", false},
	{"unspecified ipv6", "https://[::]/backchannel", false},
	{"unique-local ipv6", "https://[fc00::1]/backchannel", false},
	{"unique-local ipv6 fd", "https://[fd12:3456::1]/backchannel", false},
	{"link-local ipv6", "https://[fe80::1]/backchannel", false},
	{"multicast ipv6", "https://[ff02::1]/backchannel", false},
	{"multicast ipv4", "https://224.0.0.1/backchannel", false},
	{"wildcard", "https://rp.example.com/*", false},
	{"fragment", "https://rp.example.com/backchannel#frag", false},
	{"empty fragment", "https://rp.example.com/backchannel#", false},
	{"userinfo", "https://user@rp.example.com/backchannel", false},
	{"relative", "/backchannel", false},
	{"empty", "", false},
	{"malformed escape", "https://rp.example.com/%zz", false},
}

func TestValidRedirectSyntaxCorpus(t *testing.T) {
	for _, kind := range kinds {
		for _, tc := range syntaxCorpus {
			t.Run(string(kind)+"/"+tc.name, func(t *testing.T) {
				if got := oidcpolicy.ValidRedirect(kind, tc.uri); got != tc.want {
					t.Fatalf("ValidRedirect(%q, %q) = %v, want %v", kind, tc.uri, got, tc.want)
				}
			})
		}
	}
}

func TestValidRedirectBrowserKindsShareLoopbackException(t *testing.T) {
	for _, kind := range browserKinds {
		for _, tc := range browserCorpus {
			t.Run(string(kind)+"/"+tc.name, func(t *testing.T) {
				if got := oidcpolicy.ValidRedirect(kind, tc.uri); got != tc.want {
					t.Fatalf("ValidRedirect(%q, %q) = %v, want %v", kind, tc.uri, got, tc.want)
				}
			})
		}
	}
	// The exception is browser-only: a loopback back-channel target would make
	// auth-service POST logout tokens into its own network.
	for _, tc := range browserCorpus {
		if tc.want && oidcpolicy.ValidRedirect(oidcpolicy.BackChannel, tc.uri) {
			t.Fatalf("browser loopback URI %q accepted for BackChannel", tc.uri)
		}
	}
}

func TestValidRedirectBackChannel(t *testing.T) {
	for _, tc := range backChannelCorpus {
		t.Run(tc.name, func(t *testing.T) {
			if got := oidcpolicy.ValidRedirect(oidcpolicy.BackChannel, tc.uri); got != tc.want {
				t.Fatalf("ValidRedirect(back_channel, %q) = %v, want %v", tc.uri, got, tc.want)
			}
		})
	}
}

// Property: the two browser-facing kinds stay interchangeable, and copying a
// registered URI from Redirect to PostLogout never changes its validity.
func TestValidRedirectBrowserKindsAgree(t *testing.T) {
	corpus := append(append([]uriCase{}, syntaxCorpus...), browserCorpus...)
	for _, tc := range corpus {
		for _, kind := range browserKinds[1:] {
			if got := oidcpolicy.ValidRedirect(kind, tc.uri); got != oidcpolicy.ValidRedirect(oidcpolicy.Redirect, tc.uri) {
				t.Fatalf("kind %q diverges for %q", kind, tc.uri)
			}
		}
	}
}

// Property: every accepted URI becomes invalid when any fragment is appended,
// including the empty trailing "#" that url.Parse hides in Fragment.
func TestValidRedirectRejectsAnyFragment(t *testing.T) {
	for _, kind := range kinds {
		for _, base := range []string{
			"https://rp.example.com/cb",
			"https://localhost/cb",
			"http://localhost:8080/cb",
			"https://rp.example.com/cb?state=s",
		} {
			for _, suffix := range []string{"#", "#frag", "#/path"} {
				if oidcpolicy.ValidRedirect(kind, base+suffix) {
					t.Fatalf("URI with fragment %q accepted for kind %q", base+suffix, kind)
				}
			}
		}
	}
}

func TestValidRedirectUnknownKindFailsClosed(t *testing.T) {
	for _, uri := range []string{
		"https://rp.example.com/cb",
		"http://localhost:8080/cb",
	} {
		if oidcpolicy.ValidRedirect("other", uri) {
			t.Fatalf("unknown field kind must not inherit a rule for %q", uri)
		}
	}
}

package httpmiddleware_test

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
)

func TestSecureCookiePolicyTrustedProxy(t *testing.T) {
	t.Setenv("COOKIE_SECURE", "auto")
	t.Setenv("TRUSTED_PROXIES", "127.0.0.1,10.0.0.0/8")
	policy, err := httpmiddleware.SecureCookiePolicyFromEnv()
	if err != nil {
		t.Fatalf("policy from env: %v", err)
	}

	tests := []struct {
		name       string
		remoteAddr string
		proto      string
		tls        bool
		want       bool
	}{
		{"trusted proxy https", "127.0.0.1:443", "https", false, true},
		{"trusted CIDR https", "10.1.2.3:443", "https", false, true},
		{"ipv4-mapped ipv6 trusted CIDR https", "[::ffff:10.1.2.3]:443", "https", false, true},
		{"ipv4-mapped ipv6 trusted ip https", "[::ffff:127.0.0.1]:443", "https", false, true},
		{"trusted proxy http", "127.0.0.1:8080", "http", false, false},
		{"missing forwarded proto", "127.0.0.1:443", "", false, false},
		{"untrusted peer cannot assert https", "192.0.2.1:443", "https", false, false},
		{"client chain cannot assert https", "127.0.0.1:443", "https,http", false, false},
		{"direct tls", "127.0.0.1:443", "", true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = tt.remoteAddr
			if tt.proto != "" {
				r.Header.Set("X-Forwarded-Proto", tt.proto)
			}
			if tt.tls {
				r.TLS = &tls.ConnectionState{}
			}
			if got := policy.Secure(r); got != tt.want {
				t.Fatalf("Secure() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSecureCookiePolicyUsesLastForwardedProtoValue(t *testing.T) {
	t.Setenv("COOKIE_SECURE", "auto")
	t.Setenv("TRUSTED_PROXIES", "10.0.0.0/8")
	policy, err := httpmiddleware.SecureCookiePolicyFromEnv()
	if err != nil {
		t.Fatalf("policy from env: %v", err)
	}
	tests := []struct {
		name   string
		values []string
		want   bool
	}{
		{"proxy last line overrides client https", []string{"https", "http"}, false},
		{"proxy last line https wins", []string{"http", "https"}, true},
		{"comma chain uses last token", []string{"https, http"}, false},
		{"last line comma chain uses last token", []string{"https", "http, https"}, true},
		{"last empty line keeps previous non-empty", []string{"https", " "}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = "10.1.2.3:443"
			for _, value := range tt.values {
				r.Header.Add("X-Forwarded-Proto", value)
			}
			if got := policy.Secure(r); got != tt.want {
				t.Fatalf("Secure() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSecureCookiePolicyExplicitOverride(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  bool
	}{{"true", true}, {"false", false}, {"TRUE", true}, {"False", false}} {
		t.Run(tc.value, func(t *testing.T) {
			t.Setenv("COOKIE_SECURE", tc.value)
			t.Setenv("TRUSTED_PROXIES", "")
			policy, err := httpmiddleware.SecureCookiePolicyFromEnv()
			if err != nil {
				t.Fatalf("policy from env: %v", err)
			}
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			if got := policy.Secure(r); got != tc.want {
				t.Fatalf("Secure() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSecureCookiePolicyRejectsInvalidConfig(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"COOKIE_SECURE", "yes"},
		{"TRUSTED_PROXIES", "not-an-ip"},
		{"TRUSTED_PROXIES", "10.0.0.0/99"},
	} {
		t.Run(tc.key+"="+tc.value, func(t *testing.T) {
			t.Setenv("COOKIE_SECURE", "auto")
			t.Setenv("TRUSTED_PROXIES", "")
			t.Setenv(tc.key, tc.value)
			if _, err := httpmiddleware.SecureCookiePolicyFromEnv(); err == nil {
				t.Fatal("expected invalid config to fail closed")
			}
		})
	}
}

func TestSecureFromRequestIgnoresForwardedHeader(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("X-Forwarded-Proto", "https")
	if httpmiddleware.SecureFromRequest(r) {
		t.Fatal("default policy must ignore forwarded headers")
	}
}

func TestTrustedProxiesFromEnv(t *testing.T) {
	t.Run("empty means trust no proxy", func(t *testing.T) {
		t.Setenv("TRUSTED_PROXIES", "")
		got, err := httpmiddleware.TrustedProxiesFromEnv()
		if err != nil || len(got) != 0 {
			t.Fatalf("got %v / %v, want empty list", got, err)
		}
	})
	t.Run("accepts IPs and CIDRs", func(t *testing.T) {
		t.Setenv("TRUSTED_PROXIES", " 127.0.0.1, 10.0.0.0/8 ")
		got, err := httpmiddleware.TrustedProxiesFromEnv()
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"127.0.0.1/32", "10.0.0.0/8"}
		if len(got) != len(want) {
			t.Fatalf("got %v, want %v", got, want)
		}
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("got %v, want %v", got, want)
			}
		}
	})
	t.Run("invalid entry is an error", func(t *testing.T) {
		t.Setenv("TRUSTED_PROXIES", "not-an-ip")
		if _, err := httpmiddleware.TrustedProxiesFromEnv(); err == nil {
			t.Fatal("invalid TRUSTED_PROXIES must fail startup")
		}
	})
}

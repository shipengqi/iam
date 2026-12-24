package domainverify

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/netguard"
)

func TestValidateChallengeUsesExactResourceAndChallenge(t *testing.T) {
	doc := Document{Resource: "https://api.example.com", IAMChallenge: "abc123"}
	if err := ValidateChallenge(doc, "api.example.com", "abc123"); err != nil {
		t.Fatalf("valid document rejected: %v", err)
	}
	doc.Resource = "https://api.example.com/"
	if err := ValidateChallenge(doc, "api.example.com", "abc123"); !errors.Is(err, ErrInvalidDoc) {
		t.Fatalf("trailing slash must fail: %v", err)
	}
	doc.Resource = "https://api.example.com"
	if err := ValidateChallenge(doc, "api.example.com", "wrong"); !errors.Is(err, ErrInvalidDoc) {
		t.Fatalf("challenge mismatch must fail: %v", err)
	}
}

func TestHTTPFetcherDisablesIdleConnectionReuseAndProxy(t *testing.T) {
	fetcher := NewHTTPFetcher()
	transport, ok := fetcher.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T, want *http.Transport", fetcher.client.Transport)
	}
	if transport.Proxy != nil {
		t.Fatal("domain verify transport must explicitly disable Proxy")
	}
	if !transport.DisableKeepAlives {
		t.Fatal("domain verify transport must not keep idle connections")
	}
	if transport.MaxIdleConns > 1 || transport.MaxIdleConnsPerHost > 1 {
		t.Fatalf("idle connection caps = %d/%d, want <= 1", transport.MaxIdleConns, transport.MaxIdleConnsPerHost)
	}
	if transport.IdleConnTimeout <= 0 || transport.IdleConnTimeout > 5*time.Second {
		t.Fatalf("IdleConnTimeout = %v, want (0, 5s]", transport.IdleConnTimeout)
	}
	if transport.TLSHandshakeTimeout <= 0 || transport.TLSHandshakeTimeout > 5*time.Second {
		t.Fatalf("TLSHandshakeTimeout = %v, want (0, 5s]", transport.TLSHandshakeTimeout)
	}
	if transport.ResponseHeaderTimeout <= 0 || transport.ResponseHeaderTimeout > 5*time.Second {
		t.Fatalf("ResponseHeaderTimeout = %v, want (0, 5s]", transport.ResponseHeaderTimeout)
	}
}

// TestFetcherBlocksPrivateDNSAndDialsResolvedIP 证明解析结果先经过 netguard 公网校验，
// 且连接使用解析出的 IP 而不是再次解析 hostname（DNS rebinding 防护）。
func TestFetcherBlocksPrivateDNSAndDialsResolvedIP(t *testing.T) {
	dialed := ""
	fetcher := newHTTPFetcher(
		func(context.Context, string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
		},
		func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = addr
			return nil, errors.New("unexpected dial")
		},
	)
	if _, err := fetcher.Fetch(context.Background(), "api.example.com"); !errors.Is(err, netguard.ErrTargetBlocked) {
		t.Fatalf("private DNS error = %v, want netguard.ErrTargetBlocked", err)
	}
	if dialed != "" {
		t.Fatalf("private address was dialed: %s", dialed)
	}

	// ADMIN-17：解析到保留段同样必须整体拒绝，且不能发起拨号。
	for _, blocked := range []string{"100.64.0.1", "198.18.0.1", "64:ff9b::10.0.0.5", "::ffff:10.0.0.5"} {
		dialed = ""
		fetcher = newHTTPFetcher(
			func(context.Context, string) ([]net.IPAddr, error) {
				return []net.IPAddr{{IP: net.ParseIP(blocked)}}, nil
			},
			func(_ context.Context, _, addr string) (net.Conn, error) {
				dialed = addr
				return nil, errors.New("unexpected dial")
			},
		)
		if _, err := fetcher.Fetch(context.Background(), "api.example.com"); !errors.Is(err, netguard.ErrTargetBlocked) {
			t.Fatalf("%s: error = %v, want netguard.ErrTargetBlocked", blocked, err)
		}
		if dialed != "" {
			t.Fatalf("%s: blocked address was dialed: %s", blocked, dialed)
		}
	}

	fetcher = newHTTPFetcher(
		func(context.Context, string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("1.1.1.1")}}, nil
		},
		func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = addr
			return nil, errors.New("stop here")
		},
	)
	_, _ = fetcher.Fetch(context.Background(), "api.example.com")
	if dialed != "1.1.1.1:443" {
		t.Fatalf("dialed = %q, want resolved IP 1.1.1.1:443", dialed)
	}
}

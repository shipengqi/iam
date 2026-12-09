package domainverify

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestValidDomainRejectsIPPortAndUnicode(t *testing.T) {
	for _, tc := range []struct {
		domain string
		want   bool
	}{
		{"api.example.com", true},
		{"a-b.example.co.uk", true},
		{"", false},
		{"API.example.com", false},
		{"127.0.0.1", false},
		{"api.example.com:443", false},
		{"https://api.example.com", false},
		{"api.example.com/path", false},
		{"api。example.com", false},
		{"-bad.example.com", false},
	} {
		if got := ValidDomain(tc.domain); got != tc.want {
			t.Fatalf("ValidDomain(%q) = %v, want %v", tc.domain, got, tc.want)
		}
	}
}

func TestPublicIPRejectsPrivateAndMetadata(t *testing.T) {
	for _, address := range []string{
		"10.1.2.3", "172.16.0.1", "192.168.1.1", "127.0.0.1",
		"169.254.169.254", "::1", "fe80::1", "fd00:ec2::254", "224.0.0.1",
	} {
		if publicIP(net.ParseIP(address)) {
			t.Fatalf("publicIP(%s) = true, want false", address)
		}
	}
	for _, address := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		if !publicIP(net.ParseIP(address)) {
			t.Fatalf("publicIP(%s) = false, want true", address)
		}
	}
}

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

// TestFetcherBlocksPrivateDNSAndDialsResolvedIP 证明解析结果先经过公网校验，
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
	if _, err := fetcher.Fetch(context.Background(), "api.example.com"); !errors.Is(err, ErrBlockedTarget) {
		t.Fatalf("private DNS error = %v, want ErrBlockedTarget", err)
	}
	if dialed != "" {
		t.Fatalf("private address was dialed: %s", dialed)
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

package netguard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

func TestIsPublicAddrBlocksReservedRanges(t *testing.T) {
	blocked := []string{
		"0.0.0.0", "127.0.0.1", "127.255.255.254", "10.1.2.3", "172.16.0.1", "172.31.255.255",
		"192.168.1.1", "169.254.169.254", "100.64.0.1", "100.127.255.254",
		"192.0.0.8", "192.0.2.5", "192.88.99.1", "198.18.0.1", "198.19.255.254",
		"198.51.100.7", "203.0.113.9", "224.0.0.1", "239.255.255.255",
		"240.0.0.1", "255.255.255.255",
		"::", "::1", "fc00::1", "fd12:3456::1", "fe80::1", "ff02::1", "2001:db8::1",
		"64:ff9b::10.0.0.5", "64:ff9b:1::1", "100::1", "2001::1", "2002:0a00:0001::1",
		// 4-in-6 必须按 IPv4 规则判定，否则私有段会被 IPv6 前缀绕过。
		"::ffff:10.0.0.5", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:100.64.0.1",
	}
	for _, raw := range blocked {
		if IsPublicAddr(netip.MustParseAddr(raw)) {
			t.Errorf("%s must be blocked", raw)
		}
	}
}

func TestIsPublicAddrAllowsPublicUnicast(t *testing.T) {
	allowed := []string{"93.184.216.34", "1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "2001:4860:4860::8888"}
	for _, raw := range allowed {
		if !IsPublicAddr(netip.MustParseAddr(raw)) {
			t.Errorf("%s must be allowed", raw)
		}
	}
}

func TestIsPublicAddrRejectsZoneAndInvalid(t *testing.T) {
	if IsPublicAddr(netip.Addr{}) {
		t.Fatal("invalid addr must be blocked")
	}
	if IsPublicAddr(netip.MustParseAddr("fe80::1%eth0")) {
		t.Fatal("zoned address must be blocked")
	}
	if IsPublicAddr(netip.MustParseAddr("2001:4860:4860::8888%eth0")) {
		t.Fatal("zoned public address must be blocked")
	}
}

func TestIsPublicIPMatchesIsPublicAddr(t *testing.T) {
	if IsPublicIP(net.ParseIP("100.64.0.1")) {
		t.Fatal("CGNAT must be blocked")
	}
	if !IsPublicIP(net.ParseIP("93.184.216.34")) {
		t.Fatal("public IPv4 must be allowed")
	}
	if IsPublicIP(nil) {
		t.Fatal("nil IP must be blocked")
	}
}

func TestValidDomainAndReservedHosts(t *testing.T) {
	valid := []string{"api.example.com", "sub-1.billing.example.co.uk"}
	for _, d := range valid {
		if !IsPublicDomain(d) {
			t.Errorf("IsPublicDomain(%q) = false, want true", d)
		}
	}
	invalid := []string{
		"", "localhost", "API.Example.com", "api.example.com.", "127.0.0.1", "93.184.216.34",
		"api.example.com:443", "https://api.example.com", "-bad.example.com", "bad-.example.com",
		"例.example.com", "singlelabel", "app.localhost", "printer.local", "db.internal",
		"host.localdomain", "router.home.arpa", "metadata.google.internal", "cloud.metadata",
	}
	for _, d := range invalid {
		if IsPublicDomain(d) {
			t.Errorf("IsPublicDomain(%q) = true, want false", d)
		}
	}
}

func TestValidateURLPolicies(t *testing.T) {
	ctx := context.Background()
	publicLookup := func(_ context.Context, _ string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
	}
	mixedLookup := func(_ context.Context, _ string) ([]net.IPAddr, error) {
		return []net.IPAddr{
			{IP: net.ParseIP("93.184.216.34")},
			{IP: net.ParseIP("10.0.0.5")},
		}, nil
	}

	// 严格无端口无 IP（如应用品牌资产）
	if _, err := ValidateURL(ctx, "https://cdn.example.com/logo.png", URLPolicy{}); err != nil {
		t.Fatalf("valid brand url rejected: %v", err)
	}
	if _, err := ValidateURL(ctx, "https://cdn.example.com:8443/logo.png", URLPolicy{}); !errors.Is(err, ErrPortNotAllowed) {
		t.Fatalf("port policy err = %v, want ErrPortNotAllowed", err)
	}
	if _, err := ValidateURL(ctx, "https://svc.internal/logo.png", URLPolicy{}); !errors.Is(err, ErrHostNotPublic) {
		t.Fatalf("reserved suffix err = %v, want ErrHostNotPublic", err)
	}
	if _, err := ValidateURL(ctx, "https://user:pass@cdn.example.com/logo.png", URLPolicy{}); !errors.Is(err, ErrCredentialsNotAllowed) {
		t.Fatalf("userinfo err = %v, want ErrCredentialsNotAllowed", err)
	}

	// LDAPS + 显式端口（如联邦目录）
	if _, err := ValidateURL(ctx, "ldaps://dir.example.com:636", URLPolicy{Schemes: []string{"ldaps"}, AllowPort: true}); err != nil {
		t.Fatalf("valid ldaps rejected: %v", err)
	}
	if _, err := ValidateURL(ctx, "ldap://dir.example.com:389", URLPolicy{Schemes: []string{"ldaps"}, AllowPort: true}); !errors.Is(err, ErrSchemeNotAllowed) {
		t.Fatalf("plaintext ldap err = %v, want ErrSchemeNotAllowed", err)
	}

	// Webhook：允许公网 IP、显式端口与 DNS 预解析，但混合公私网结果整体拒绝
	if _, err := ValidateURL(ctx, "https://93.184.216.34:8443/hook", URLPolicy{AllowIP: true, AllowPort: true, ResolveDNS: true, Lookup: publicLookup}); err != nil {
		t.Fatalf("public IP webhook rejected: %v", err)
	}
	if _, err := ValidateURL(ctx, "https://10.0.0.5/hook", URLPolicy{AllowIP: true, AllowPort: true, ResolveDNS: true, Lookup: publicLookup}); !errors.Is(err, ErrTargetBlocked) {
		t.Fatalf("private IP webhook err = %v, want ErrTargetBlocked", err)
	}
	if _, err := ValidateURL(ctx, "https://evil.example.com/hook", URLPolicy{AllowIP: true, AllowPort: true, ResolveDNS: true, Lookup: mixedLookup}); !errors.Is(err, ErrTargetBlocked) {
		t.Fatalf("mixed DNS webhook err = %v, want ErrTargetBlocked", err)
	}
	if _, err := ValidateURL(ctx, "https://missing.example.com/hook", URLPolicy{
		AllowIP: true, AllowPort: true, ResolveDNS: true,
		Lookup: func(context.Context, string) ([]net.IPAddr, error) { return nil, errors.New("nxdomain") },
	}); !errors.Is(err, ErrResolveFailed) {
		t.Fatalf("nxdomain err = %v, want ErrResolveFailed", err)
	}
}

func TestNewHTTPClientEnforcesNoProxyPortAndMultiIPFallback(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9999")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:9999")

	var dialed []string
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	client := NewHTTPClient(ClientOptions{
		Timeout:           2 * time.Second,
		DisableKeepAlives: true,
		AllowedPort:       "443",
		DenyIPLiteral:     true,
		Lookup: func(_ context.Context, _ string) ([]net.IPAddr, error) {
			return []net.IPAddr{
				{IP: net.ParseIP("93.184.216.34")},
				{IP: net.ParseIP("1.1.1.1")},
			}, nil
		},
		Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			if addr == "93.184.216.34:443" {
				return nil, errors.New("first ip unreachable")
			}
			return c1, nil
		},
	})
	tr := client.Transport.(*http.Transport)
	if tr.Proxy != nil {
		t.Fatal("NewHTTPClient must unconditionally set Proxy: nil")
	}
	// 非 443 端口被拒绝
	if _, err := tr.DialContext(context.Background(), "tcp", "api.example.com:8443"); !errors.Is(err, ErrTargetBlocked) {
		t.Fatalf("disallowed port err = %v, want ErrTargetBlocked", err)
	}
	// IP 字面量被拒绝
	if _, err := tr.DialContext(context.Background(), "tcp", "93.184.216.34:443"); !errors.Is(err, ErrTargetBlocked) {
		t.Fatalf("disallowed ip literal err = %v, want ErrTargetBlocked", err)
	}
	// 多 IP 回退：首个公网 IP 拨号失败后尝试第二个已校验公网 IP
	conn, err := tr.DialContext(context.Background(), "tcp", "api.example.com:443")
	if err != nil || conn != c1 {
		t.Fatalf("multi-IP fallback failed: conn=%v err=%v", conn, err)
	}
	if len(dialed) != 2 || dialed[0] != "93.184.216.34:443" || dialed[1] != "1.1.1.1:443" {
		t.Fatalf("dialed = %v, want [93.184.216.34:443 1.1.1.1:443]", dialed)
	}
}

package netguard

import (
	"net"
	"net/netip"
	"testing"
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
	zoned := netip.MustParseAddr("fe80::1%eth0")
	if IsPublicAddr(zoned) {
		t.Fatal("zoned address must be blocked")
	}
	// 带 zone 的公网字面量也不能绕过规则。
	publicZoned := netip.MustParseAddr("2001:4860:4860::8888%eth0")
	if IsPublicAddr(publicZoned) {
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

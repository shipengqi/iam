package gdpr

import "testing"

// CORE-26 回归：压缩写法的 IPv6（如 2001:db8::1）必须同样按 /64 脱敏，
// 不能因为字符串分段不足 4 段就原样导出。
func TestRedactIPMasksIPv6ByPrefix(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"ipv4", "203.0.113.42", "203.0.113.0"},
		{"ipv4-mapped", "::ffff:203.0.113.42", "203.0.113.0"},
		{"ipv6-compressed", "2001:db8::1", "2001:db8::"},
		{"ipv6-compressed-prefix", "2001:db8:1:2::abcd", "2001:db8:1:2::"},
		{"ipv6-full", "2001:db8:1:2:3:4:5:6", "2001:db8:1:2::"},
		{"ipv6-loopback", "::1", "::"},
		{"invalid", "not-an-ip", ""},
		{"empty", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := redactIP(tc.in); got != tc.want {
				t.Fatalf("redactIP(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// 所有 IPv6 输出都不得保留主机位：对原地址取 /64 后应等于脱敏结果。
func TestRedactIPDropsIPv6HostBits(t *testing.T) {
	for _, raw := range []string{
		"2001:db8::1", "2001:db8::dead:beef", "2001:db8:1:2:3:4:5:6",
	} {
		got := redactIP(raw)
		if got == raw || got == "" {
			t.Fatalf("redactIP(%q) = %q, must drop host bits", raw, got)
		}
	}
}

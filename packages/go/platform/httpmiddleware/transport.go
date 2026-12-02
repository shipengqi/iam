package httpmiddleware

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
)

// SecureCookiePolicy decides whether the SSO cookie must carry the Secure
// attribute. Production deployments terminate TLS at a reverse proxy, so the
// Go process cannot infer the external scheme from r.TLS alone.
//
// The policy is fail-closed: X-Forwarded-Proto is honored only when the direct
// peer (r.RemoteAddr, never the client-controlled X-Forwarded-For) is listed in
// TRUSTED_PROXIES. With no explicit policy the historical TLS-only behavior is
// kept for unit tests and direct deployments.
type SecureCookiePolicy struct {
	forced  *bool
	trusted []netip.Prefix
}

// SecureCookiePolicyFromEnv reads the deployment-level HTTPS policy:
//
//   - COOKIE_SECURE=auto|"" : infer from TLS or a trusted proxy (default)
//     COOKIE_SECURE=true|false : explicitly force the attribute on/off
//   - TRUSTED_PROXIES : comma-separated IPs or CIDRs of allowed TLS terminators
//
// Invalid entries are a startup error; silently ignoring them would widen the
// set of peers allowed to assert an external HTTPS scheme.
func SecureCookiePolicyFromEnv() (SecureCookiePolicy, error) {
	var policy SecureCookiePolicy
	switch strings.ToLower(strings.TrimSpace(os.Getenv("COOKIE_SECURE"))) {
	case "", "auto":
	case "true":
		forced := true
		policy.forced = &forced
	case "false":
		forced := false
		policy.forced = &forced
	default:
		return SecureCookiePolicy{}, fmt.Errorf("httpmiddleware: COOKIE_SECURE must be auto, true or false")
	}
	raw := strings.TrimSpace(os.Getenv("TRUSTED_PROXIES"))
	if raw == "" {
		return policy, nil
	}
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			prefix, err := netip.ParsePrefix(item)
			if err != nil {
				return SecureCookiePolicy{}, fmt.Errorf("httpmiddleware: invalid TRUSTED_PROXIES entry %q: %w", item, err)
			}
			policy.trusted = append(policy.trusted, prefix.Masked())
			continue
		}
		addr, err := netip.ParseAddr(item)
		if err != nil {
			return SecureCookiePolicy{}, fmt.Errorf("httpmiddleware: invalid TRUSTED_PROXIES entry %q: %w", item, err)
		}
		policy.trusted = append(policy.trusted, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return policy, nil
}

// Secure reports the cookie attribute for one request. An explicit deployment
// setting wins; otherwise a direct TLS connection is secure, and a forwarded
// https scheme is accepted only from a configured trusted peer. X-Forwarded-Proto
// must be set (not appended to) by that proxy; the last value is used so a
// client-supplied chain cannot pass itself off as the terminator's decision.
func (p SecureCookiePolicy) Secure(r *http.Request) bool {
	if p.forced != nil {
		return *p.forced
	}
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	if len(p.trusted) == 0 {
		return false
	}
	host := r.RemoteAddr
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false
	}
	trusted := false
	for _, prefix := range p.trusted {
		if prefix.Contains(ip) {
			trusted = true
			break
		}
	}
	if !trusted {
		return false
	}
	proto := r.Header.Get("X-Forwarded-Proto")
	if comma := strings.LastIndex(proto, ","); comma >= 0 {
		proto = proto[comma+1:]
	}
	return strings.EqualFold(strings.TrimSpace(proto), "https")
}

// SecureFromRequest is the default policy used when no deployment policy has
// been injected. It deliberately ignores forwarded headers.
func SecureFromRequest(r *http.Request) bool {
	return r != nil && r.TLS != nil
}

// Package oidcpolicy owns the rule that decides which redirect URIs may be
// registered for an OIDC client. It is deliberately dependency-free so the
// admin registration path and the auth-service execution path compile against
// the same bytes.
package oidcpolicy

import (
	"net"
	"net/url"
	"strings"
)

// Kind names the client field a URI is being validated for. It is an explicit
// argument rather than a copied predicate: registration and execution must
// agree on every field, while a new field cannot silently inherit the rule.
type Kind string

const (
	Redirect    Kind = "redirect"
	PostLogout  Kind = "post_logout"
	BackChannel Kind = "back_channel"
)

// ValidRedirect reports whether uri may be registered in the given field.
// Registration sets are authoritative and matched exactly (no normalization,
// wildcards, fragments or userinfo).
//
// Redirect and PostLogout are visited by the user's browser, so https and
// explicit loopback http are admitted. BackChannel is posted to by auth-service
// itself during back-channel logout: it must be https and must not name a host
// that only routes back into the deployment (loopback, private, link-local,
// multicast or unspecified), otherwise client registration is an SSRF
// primitive. An unknown kind fails closed.
func ValidRedirect(kind Kind, uri string) bool {
	switch kind {
	case Redirect, PostLogout, BackChannel:
	default:
		return false
	}
	// url.Parse folds a bare trailing "#" into an empty Fragment, so reject the
	// raw delimiter as well: no registered URI may carry a fragment, empty or
	// not.
	if strings.ContainsRune(uri, '#') {
		return false
	}
	u, err := url.Parse(uri)
	if err != nil || !u.IsAbs() || u.Host == "" || u.User != nil || u.Fragment != "" ||
		strings.ContainsRune(uri, '*') {
		return false
	}
	host := u.Hostname()
	if host == "" {
		return false
	}
	if kind == BackChannel {
		return u.Scheme == "https" && !isInternalHost(host)
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		return isLoopbackHost(host)
	default:
		return false
	}
}

// isLoopbackHost recognizes the browser-facing development exception:
// "localhost" (RFC 6761, subdomains included) and any literal loopback IP.
func isLoopbackHost(host string) bool {
	host = normalizeHost(host)
	if isLocalhostName(host) {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// isInternalHost reports whether host can only route inside the deployment
// from auth-service's network position. The decision is syntactic: DNS names
// cannot be resolved here, so only literal addresses and localhost are judged.
func isInternalHost(host string) bool {
	host = normalizeHost(host)
	if isLocalhostName(host) {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	// Normalize IPv4-mapped IPv6 ("::ffff:127.0.0.1") to its 4-byte form so the
	// IPv4 predicates below judge it as IPv4.
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast()
}

func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

func isLocalhostName(host string) bool {
	return host == "localhost" || strings.HasSuffix(host, ".localhost")
}

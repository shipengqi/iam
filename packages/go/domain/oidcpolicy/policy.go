// Package oidcpolicy owns the rule that decides which redirect URIs may be
// registered for an OIDC client. It is deliberately dependency-free so the
// admin registration path and the auth-service execution path compile against
// the same bytes.
package oidcpolicy

import (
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
// wildcards, fragments or userinfo). Only https and explicit loopback http are
// admitted; an unknown kind fails closed.
func ValidRedirect(kind Kind, uri string) bool {
	switch kind {
	case Redirect, PostLogout, BackChannel:
	default:
		return false
	}
	u, err := url.Parse(uri)
	return err == nil && u.IsAbs() && u.Host != "" && u.User == nil && u.Fragment == "" &&
		!strings.Contains(uri, "*") &&
		(u.Scheme == "https" || (u.Scheme == "http" && isLoopback(u.Hostname())))
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

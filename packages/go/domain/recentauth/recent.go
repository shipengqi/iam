// Package recentauth defines the shared recent-authentication predicate.
package recentauth

import (
	"errors"
	"time"
)

// Named windows preserve the C2 authenticator and C4 federation requirements.
const (
	AuthenticatorWindow    = 15 * time.Minute
	FederatedBindingWindow = 5 * time.Minute
)

var ErrRequired = errors.New("recent authentication required")

type Evidence struct {
	CredentialVersion int64
	Methods           []string
	AuthTime          time.Time
}

// RequireRecent checks trusted evidence shape and age. Callers separately
// compare the credential generation against the authoritative account state.
func RequireRecent(ev Evidence, now time.Time, window time.Duration) error {
	if window <= 0 || ev.CredentialVersion <= 0 || len(ev.Methods) == 0 || ev.AuthTime.IsZero() ||
		ev.AuthTime.After(now.Add(time.Minute)) || now.Sub(ev.AuthTime) > window {
		return ErrRequired
	}
	return nil
}
